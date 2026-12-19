// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/apptarget"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
	"github.com/Privasys/cli/internal/secrets"
)

// slugifyDisplayName reduces a friendly display name (e.g. "Web Search (Brave)")
// to its canonical app-name form: lowercase, spaces to hyphens, everything else
// dropped. Kept in lockstep with the management-service and the portal so a
// display name always corresponds to the app name.
func slugifyDisplayName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

func newAppsCreateCmd() *cobra.Command {
	var (
		name, displayName, description string
		source, appType                string
		commitURL, image               string
		storage                        bool
		cloudImageName, cloudChannel   string
		enclave                        string
		size                           string
		keyProvider                    string
		exportable                     bool
	)
	cmd := &cobra.Command{
		Use:   "create --name <name> --source <upload|github|package|cloud_image> [flags]",
		Short: "Create a new app",
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if name == "" || source == "" {
				return fmt.Errorf("--name and --source are required")
			}
			// A friendly display name must reduce to the canonical app name
			// (lowercase, spaces to hyphens, other characters dropped). Checked
			// locally for a fast, clear error; the server enforces it too.
			if displayName != "" {
				canonical := strings.ToLower(strings.TrimSpace(name))
				if slug := slugifyDisplayName(displayName); slug != canonical {
					return fmt.Errorf("--display-name %q must reduce to --name %q (it reduces to %q): lowercase, spaces become hyphens, other characters are dropped", displayName, canonical, slug)
				}
			}
			body := map[string]interface{}{"name": name, "source_type": source}
			putStr(body, "display_name", displayName)
			putStr(body, "description", description)
			putStr(body, "app_type", appType)
			putStr(body, "commit_url", commitURL)
			putStr(body, "container_image", image)
			putStr(body, "cloud_image_name", cloudImageName)
			putStr(body, "cloud_image_channel", cloudChannel)
			putStr(body, "enclave_id", enclave)
			// container_port is platform-allocated (the app listens on $PORT);
			// not a user input. See bug #43.
			if storage {
				body["container_storage"] = true
			}
			putStr(body, "key_provider", keyProvider)
			if exportable {
				switch keyProvider {
				case "", "enclave_generated", "byok":
				default:
					return fmt.Errorf("--exportable is for the platform default key and byok keys, not --key-provider %s", keyProvider)
				}
				body["vault_key_exportable"] = true
			}
			if size != "" {
				slug, err := normalizeInstanceSize(size)
				if err != nil {
					return err
				}
				body["instance_size"] = slug
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			app, err := client.CreateApp(cmd.Context(), body)
			if err != nil {
				if exportable {
					return fmt.Errorf("the platform refused an exportable key: %w", err)
				}
				return err
			}
			if !env.Quiet {
				output.Success(os.Stderr, "Created app %s (%s)", output.Str(app, "name"), output.Str(app, "id"))
				if exportable {
					if v, ok := app["vault_key_exportable"].(bool); !ok || !v {
						fmt.Fprintln(os.Stderr, "Note: this platform did not record the key as exportable; it does not take the choice yet.")
					}
				}
			}
			return output.Emit(env.Format, app, func() output.Table {
				return kvTable(app, []string{"name", "id", "app_type", "source_type", "status"})
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&name, "name", "", "app name (DNS-safe)")
	f.StringVar(&displayName, "display-name", "", "human-friendly name")
	f.StringVar(&description, "description", "", "description")
	f.StringVar(&source, "source", "", "source type: upload|github|package|cloud_image")
	f.StringVar(&appType, "type", "", "app type: wasm|container")
	f.StringVar(&commitURL, "commit-url", "", "GitHub commit URL (github source)")
	f.StringVar(&image, "image", "", "container image ref (package source)")
	f.BoolVar(&storage, "storage", false, "request encrypted container storage")
	f.StringVar(&keyProvider, "key-provider", "", "storage key: byok (you create and hold it: 'apps key create'; required for backups) or the platform default")
	f.BoolVar(&exportable, "exportable", false, "let the owner, and the members the owner chooses, export the app's storage key (off by default, byok included; fixed for the key's life). A key that is not exportable cannot be recovered by anyone if its vaults are lost: choose this or keep your own byok copy if you need recovery")
	f.StringVar(&cloudImageName, "cloud-image-name", "", "cloud image name (cloud_image source)")
	f.StringVar(&cloudChannel, "cloud-image-channel", "", "cloud image channel (cloud_image source)")
	f.StringVar(&enclave, "enclave", "", "target enclave id")
	f.StringVar(&size, "size", "", "container VM size: micro|small|medium|large|xlarge (or Confidential-* name; default micro, fixed at creation)")
	return cmd
}

// normalizeInstanceSize maps a --size value to the wire slug. Accepts the bare
// slug (micro..xlarge) or the canonical Confidential-* name, case-insensitive.
func normalizeInstanceSize(v string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(v))
	slug = strings.TrimPrefix(slug, "confidential-")
	switch slug {
	case "micro", "small", "medium", "large", "xlarge":
		return slug, nil
	}
	return "", fmt.Errorf("--size must be one of micro, small, medium, large, xlarge (got %q); see 'privasys apps sizes'", v)
}

func newAppsSizesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "sizes",
		Short: "List the Confidential-* container VM sizes and rates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			sizes, err := client.InstanceSizes(cmd.Context())
			if err != nil {
				return err
			}
			return output.Emit(env.Format, map[string]interface{}{"sizes": sizes}, func() output.Table {
				rows := make([][]string, 0, len(sizes))
				for _, s := range sizes {
					perHour := numField(s, "credits_per_hour")
					rows = append(rows, []string{
						output.Str(s, "slug"),
						output.Str(s, "size"),
						fmt.Sprintf("%d", int64(numField(s, "vcpu"))),
						fmt.Sprintf("%d GB", int64(numField(s, "ram_gb"))),
						fmt.Sprintf("%d GB", int64(numField(s, "storage_gb"))),
						// The meter tick: charged per started hour (decision 2026-07-13).
						output.Money(perHour),
						// 720h = the price book's published month (Micro £43.20/mo).
						output.Money(perHour * 720),
					})
				}
				return output.Table{
					Headers: []string{"SLUG", "SIZE", "VCPU", "RAM", "STORAGE", "PER HOUR", "PER MONTH (720 H)"},
					Rows:    rows,
				}
			})
		},
	}
}

// currentStoreFields returns an app's existing store_* listing as an
// UpdateStoreListing payload. The server overwrites ALL store fields on every
// call (no partial merge), so any command that changes a subset must seed from
// this to avoid wiping the rest. display_name is left out on purpose — the
// server treats it as an optional pointer and leaves it untouched when absent.
func currentStoreFields(app map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"store_tagline":       output.Str(app, "store_tagline"),
		"store_description":   output.Str(app, "store_description"),
		"store_category":      output.Str(app, "store_category"),
		"store_icon_url":      output.Str(app, "store_icon_url"),
		"store_screenshots":   app["store_screenshots"],
		"store_privacy_url":   output.Str(app, "store_privacy_url"),
		"store_tos_url":       output.Str(app, "store_tos_url"),
		"store_website_url":   output.Str(app, "store_website_url"),
		"store_support_email": output.Str(app, "store_support_email"),
		"store_keywords":      output.Str(app, "store_keywords"),
	}
}

func newAppsRenameCmd() *cobra.Command {
	var title string
	cmd := &cobra.Command{
		Use:   "rename <app> --title <title>",
		Short: "Change an app's display title (the canonical name/slug is immutable)",
		Long: `Sets the app's friendly display title (display_name), e.g. "Web Search (Brave)".

The title must reduce to the canonical app name (lowercase, spaces become
hyphens, other characters dropped) — the canonical name/slug itself cannot be
changed. Pass an empty --title to reset the title to the canonical name.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("title") {
				return fmt.Errorf("--title is required")
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			// Fetch the app: we need its canonical name for the slug check, and
			// its existing store fields to echo back (UpdateStoreListing does a
			// full overwrite of the listing, so a bare title change would wipe
			// the rest).
			cur, gerr := client.GetApp(cmd.Context(), appID)
			if gerr != nil {
				return gerr
			}
			canonical := output.Str(cur, "name")
			// Local slug check for a fast, clear error (the server enforces it too).
			if t := strings.TrimSpace(title); t != "" {
				if slug := slugifyDisplayName(t); slug != canonical {
					return fmt.Errorf("title %q must reduce to the app name %q (it reduces to %q): lowercase, spaces become hyphens, other characters are dropped", t, canonical, slug)
				}
			}
			fields := currentStoreFields(cur)
			fields["display_name"] = title
			app, err := client.UpdateStoreListing(cmd.Context(), appID, fields)
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Renamed %s to %q", args[0], output.Str(app, "display_name"))
			}
			return output.Emit(env.Format, app, func() output.Table {
				return kvTable(app, []string{"name", "display_name", "id"})
			})
		},
	}
	cmd.Flags().StringVar(&title, "title", "", "display title (must reduce to the canonical app name)")
	return cmd
}

func newAppsStoreListingCmd() *cobra.Command {
	var description, category, tagline, iconURL, privacyURL, tosURL, websiteURL, supportEmail, keywords string
	var screenshots []string
	cmd := &cobra.Command{
		Use:   "store-listing <app>",
		Short: "Set an app's App Store listing (Description + Category are required before deploy)",
		Long:  "Sets the App Store listing fields for an app. A Description and a Category are required before the app can be deployed or published. Only the flags you pass are updated.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			// Seed from the current listing so unspecified fields survive — the
			// server overwrites ALL store fields on every call.
			cur, gerr := client.GetApp(cmd.Context(), appID)
			if gerr != nil {
				return gerr
			}
			fields := currentStoreFields(cur)
			changed := false
			for flag, key := range map[string]string{
				"description": "store_description", "category": "store_category",
				"tagline": "store_tagline", "icon-url": "store_icon_url",
				"privacy-url": "store_privacy_url", "tos-url": "store_tos_url",
				"website-url": "store_website_url", "support-email": "store_support_email",
				"keywords": "store_keywords",
			} {
				if cmd.Flags().Changed(flag) {
					v, _ := cmd.Flags().GetString(flag)
					fields[key] = v
					changed = true
				}
			}
			if cmd.Flags().Changed("screenshot") {
				fields["store_screenshots"] = screenshots
				changed = true
			}
			if !changed {
				return fmt.Errorf("nothing to set; pass at least --description and --category")
			}
			app, err := client.UpdateStoreListing(cmd.Context(), appID, fields)
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Updated store listing for %s", args[0])
			}
			return output.Emit(env.Format, app, func() output.Table {
				return kvTable(app, []string{"name", "id", "store_description", "store_category", "published"})
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&description, "description", "", "store description (required before deploy)")
	f.StringVar(&category, "category", "", "store category (required before deploy)")
	f.StringVar(&tagline, "tagline", "", "short tagline")
	f.StringVar(&iconURL, "icon-url", "", "icon URL")
	f.StringVar(&privacyURL, "privacy-url", "", "privacy policy URL")
	f.StringVar(&tosURL, "tos-url", "", "terms-of-service URL")
	f.StringVar(&websiteURL, "website-url", "", "website URL")
	f.StringVar(&supportEmail, "support-email", "", "support email")
	f.StringVar(&keywords, "keywords", "", "comma-separated keywords")
	f.StringArrayVar(&screenshots, "screenshot", nil, "screenshot URL (repeatable)")
	return cmd
}

func newAppsDeleteCmd() *cobra.Command {
	var force, withVolume, withBackups bool
	cmd := &cobra.Command{
		Use:   "delete <app>",
		Short: "Delete an app (its volume and backups are KEPT and keep billing unless --with-volume / --with-backups)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if !force {
				extra := ""
				if withVolume {
					extra += " Its encrypted volume will be DESTROYED with it."
				}
				if withBackups {
					extra += " Its backups will be DESTROYED with it."
				}
				return usagef("this deletes app %s.%s Nothing was deleted: run it again with --force to confirm", args[0], extra)
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			msg, err := client.DeleteAppWith(cmd.Context(), appID, withVolume, withBackups)
			if err != nil {
				return err
			}
			// The platform's message says what it kept (a volume, backups).
			if msg == "" {
				msg = "app deleted"
			}
			return emitDone(cmd, env, map[string]interface{}{"status": "deleted", "id": appID, "message": msg}, "Deleted: %s", msg)
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "delete without confirmation")
	cmd.Flags().BoolVar(&withVolume, "with-volume", false, "also delete the app's encrypted volume (data destroyed; default keeps it)")
	cmd.Flags().BoolVar(&withBackups, "with-backups", false, "also delete the app's backups (restore points destroyed; default keeps them, see 'privasys backups')")
	return cmd
}

func newAppsUploadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "upload <app> <file.wasm>",
		Short: "Upload a wasm app's first module as a .wasm (built by the Privasys builder)",
		Long: `Uploads a WebAssembly module or component (.wasm, up to 32 MiB) as the
first version of a wasm app. The platform does not take compiled .cwasm files:
Privasys's public builder (github.com/Privasys/reproducible-app-builder)
compiles the .wasm, and the version is deployable once that build succeeds.
The builder's runs are public, so the .wasm and its compiled form can be seen
there. The .wasm's SHA-256 is printed; compare it with your own file.

For a later version, use 'apps versions upload'.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWasmUpload(cmd, args[0], args[1], false, "")
		},
	}
}

func newVersionsUploadCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "upload <app> <file.wasm> [--version vX.Y.Z]",
		Short: "Upload a .wasm as a new version of a wasm app (built by the Privasys builder)",
		Long: `Uploads a WebAssembly module or component (.wasm, up to 32 MiB) as a new
version of a wasm app. Privasys's public builder compiles it, and the version
is deployable once that build succeeds. The .wasm's SHA-256 is printed.
Optionally set --version to a strictly-incrementing semver (vX.Y.Z); omitted
auto-bumps the patch.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			version, _ := cmd.Flags().GetString("version")
			return runWasmUpload(cmd, args[0], args[1], true, version)
		},
	}
	c.Flags().String("version", "", "semver label vX.Y.Z (default: auto-bump the patch)")
	return c
}

// runWasmUpload checks the .wasm locally, uploads it as the app's first
// module or as a new version, and prints what the platform recorded.
func runWasmUpload(cmd *cobra.Command, appRef, path string, asVersion bool, version string) error {
	if err := api.CheckWasmFile(path); err != nil {
		return err
	}
	env, err := loadEnv(cmd)
	if err != nil {
		return err
	}
	client, err := apiClient(cmd, env)
	if err != nil {
		return err
	}
	appID, err := resolveAppID(cmd.Context(), client, appRef)
	if err != nil {
		return err
	}
	var v map[string]interface{}
	if asVersion {
		v, err = client.UploadVersionWasm(cmd.Context(), appID, path, version)
	} else {
		v, err = client.UploadAppWasm(cmd.Context(), appID, path)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Uploaded. .wasm SHA-256: %s\nThe builder is compiling it; the version is deployable once its build succeeds ('apps builds').\n", output.Str(v, "wasm_hash"))
	return output.Emit(env.Format, v, func() output.Table {
		return kvTable(v, []string{"id", "semver", "version_number", "status", "wasm_hash", "build_id"})
	})
}

func newAppsVersionsCmd() *cobra.Command {
	c := &cobra.Command{Use: "versions", Short: "Manage app versions"}
	c.AddCommand(
		newAppsVersionsListCmd(),
		newVersionsCreateCmd(),
		newVersionsUploadCmd(),
		newVersionsStageCmd(),
		newVersionsConfirmSurfacesCmd(),
		newVersionsPendingCmd(),
		newVersionsPromoteCmd(),
		newVersionsRevokeCmd(),
	)
	return c
}

// versionCreateBody builds the source-aware create body from the flags, erroring
// if zero or more than one source flag is set. version (semver) is optional.
func versionCreateBody(cmd *cobra.Command) (map[string]string, error) {
	commitURL, _ := cmd.Flags().GetString("commit-url")
	image, _ := cmd.Flags().GetString("image")
	channel, _ := cmd.Flags().GetString("channel")
	version, _ := cmd.Flags().GetString("version")
	body := map[string]string{}
	set := 0
	if commitURL != "" {
		body["commit_url"] = commitURL
		set++
	}
	if image != "" {
		body["image"] = image
		set++
	}
	if channel != "" {
		body["channel"] = channel
		set++
	}
	if set == 0 {
		return nil, fmt.Errorf("one of --commit-url (github), --image (package), or --channel (cloud_image) is required")
	}
	if set > 1 {
		return nil, fmt.Errorf("pass only one of --commit-url / --image / --channel (matching the app's source)")
	}
	if version != "" {
		body["version"] = version
	}
	return body, nil
}

func newVersionsCreateCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "create <app> [--commit-url <url> | --image <ref> | --channel <ch>] [--version vX.Y.Z]",
		Short: "Record a new version (github commit, package image, or cloud-image channel)",
		Long: `Ships a new version of an app. Pass the field matching the app's source:
  --commit-url  github apps (verifies a GPG-signed commit, triggers a build)
  --image       package apps (a pre-built container image ref)
  --channel     cloud_image apps (re-pin the latest cached disk for a channel)
Optionally set --version to a strictly-incrementing semver (vX.Y.Z); omitted
auto-bumps the patch.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			body, err := versionCreateBody(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			v, err := client.CreateVersion(cmd.Context(), appID, body)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, v, func() output.Table {
				return kvTable(v, []string{"semver", "version_number", "id", "github_commit", "container_image", "status"})
			})
		},
	}
	c.Flags().String("commit-url", "", "GitHub commit URL (github apps)")
	c.Flags().String("image", "", "container image ref (package apps)")
	c.Flags().String("channel", "", "cloud-image channel (cloud_image apps)")
	c.Flags().String("version", "", "semver to assign (vX.Y.Z; default auto-bump patch)")
	return c
}

// emitFanout renders a per-vault fan-out result ({staged|promoted, quorum,
// vaults:[…]}) and writes a one-line human summary to stderr.
func emitFanout(cmd *cobra.Command, env *Env, res map[string]interface{}, verb string) error {
	if !env.Quiet && env.Format == "table" {
		if n, ok := res[verb]; ok {
			fmt.Fprintf(cmd.ErrOrStderr(), "%s %v/%v vaults\n", verb, n, res["quorum"])
		}
	}
	return output.Emit(env.Format, res, func() output.Table {
		rows := [][]string{}
		if vs, ok := res["vaults"].([]interface{}); ok {
			for _, v := range vs {
				m, _ := v.(map[string]interface{})
				rows = append(rows, []string{
					output.Str(m, "vault"), output.Str(m, "ok"),
					output.Str(m, "pending_id"), output.Str(m, "policy_version"),
					output.Str(m, "error"),
				})
			}
		}
		return output.Table{Headers: []string{"VAULT", "OK", "PENDING", "POLICY_VER", "ERROR"}, Rows: rows}
	})
}

// showPending shows what a promote is about to approve. When the owner will be
// asked, it is shown whatever the output format or --quiet: nobody is asked to
// approve what they were not shown.
func showPending(cmd *cobra.Command, env *Env, pend interface{}, asking bool) error {
	if !asking && (env.Quiet || env.Format != "table") {
		return nil
	}
	buf, err := json.MarshalIndent(pend, "", "  ")
	if err != nil {
		return fmt.Errorf("the measurement to approve cannot be shown: %w", err)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Measurement to approve (check the digest against your build):\n%s\n", output.Visible(string(buf)))
	return nil
}

// confirm asks a y/N question. It refuses to guess in non-interactive contexts
// (--no-input or a non-TTY), where the caller must pass an explicit --yes.
func confirm(cmd *cobra.Command, env *Env, prompt string) (bool, error) {
	if env.NoInput || !stdoutIsTTY() {
		return false, fmt.Errorf("refusing to prompt; pass --yes to proceed")
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N] ", output.Visible(prompt))
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes", nil
}

// newAppsUpgradeCmd is the guided upgrade-approval flow for a vault-backed app.
func newAppsUpgradeCmd() *cobra.Command {
	var enclaveID string
	var pendingID int
	var yes bool
	cmd := &cobra.Command{
		Use:   "upgrade <app> [version]",
		Short: "Approve a vault-backed app's upgrade so its data unlocks for the new version",
		Long: `Guided upgrade approval. When a vault-backed app's measurement changes (you
deploy a new version, or the enclave is upgraded), the vault locks the data
until you, the app owner, approve the new measurement. The platform cannot do
this for you.

This stages the new measurement, shows what is being approved (the staged
profile and per-vault progress), and promotes it after your confirmation. Use
the discrete ` + "`apps versions stage|pending|promote|revoke`" + ` commands for finer
control or for scripting.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			vid, err := resolveVersionRef(ctx, client, appID, argOr(args, 1, ""))
			if err != nil {
				return err
			}
			enc, err := resolveEnclaveRef(ctx, client, appID, enclaveID)
			if err != nil {
				return err
			}

			staged, err := client.StageProfile(ctx, appID, vid, enc)
			if err != nil {
				return err
			}
			if !env.Quiet && env.Format == "table" {
				fmt.Fprintf(cmd.ErrOrStderr(), "staged %v/%v vaults\n", staged["staged"], staged["quorum"])
			}

			if !cmd.Flags().Changed("pending") {
				if pendingID, err = pendingFor(ctx, client, appID, vid, staged); err != nil {
					return err
				}
			}

			// Show exactly what is about to be approved (the verify-before-approve step).
			pend, err := client.ListPending(ctx, appID, vid)
			if err != nil {
				return err
			}
			if err := showPending(cmd, env, pend, !yes); err != nil {
				return err
			}

			if !yes {
				ok, cErr := confirm(cmd, env, fmt.Sprintf("Promote pending #%d for %s? This releases the data key to the new version.", pendingID, args[0]))
				if cErr != nil {
					return cErr
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}

			res, err := promoteWithStepUp(cmd, env, client, appID, vid, pendingID)
			if err != nil {
				return err
			}
			return emitFanout(cmd, env, res, "promoted")
		},
	}
	cmd.Flags().StringVar(&enclaveID, "enclave", "", "target enclave id (default: the only compatible one)")
	cmd.Flags().IntVar(&pendingID, "pending", 0, "pending profile id to promote (default: the one just staged)")
	addOneByOneFlag(cmd)
	cmd.Flags().BoolVar(&yes, "yes", false, "promote without an interactive confirmation")
	return cmd
}

// newAppsUpdateCmd is the one-shot, approve-before-deploy upgrade: ship a new
// version (optional), approve the measurement for a vault-backed app, then cut
// over (the server stops the old version before starting the new one).
func newAppsUpdateCmd() *cobra.Command {
	var enclaveID, location string
	var pendingID int
	var yes, watch bool
	cmd := &cobra.Command{
		Use:   "update <app> [--image <ref> | --commit-url <url> | --channel <ch>] [--version vX.Y.Z]",
		Short: "Ship + approve + deploy a new version in one step (approve-before-deploy)",
		Long: `Guided end-to-end upgrade in the correct order:
  1. ship the new version (from --image/--commit-url/--channel; omit to use the latest ready one)
  2. for a vault-backed app: stage the new measurement, show it, and promote it after your confirm
  3. deploy — the server stops the old version before starting the new one (no overlap)

This is the safe path: the data key is authorised BEFORE the cutover, so the new
version loads cleanly with no locked-data window.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			app, err := client.GetApp(ctx, appID)
			if err != nil {
				return err
			}

			// 1. Ship a new version if a source flag was given; else use the latest.
			vid := ""
			if hasVersionSource(cmd) {
				body, berr := versionCreateBody(cmd)
				if berr != nil {
					return berr
				}
				v, cerr := client.CreateVersion(ctx, appID, body)
				if cerr != nil {
					return cerr
				}
				vid = output.Str(v, "id")
				if !env.Quiet {
					output.Success(cmd.ErrOrStderr(), "shipped %s", versionLabel(v))
				}
			} else {
				vid, err = resolveVersionRef(ctx, client, appID, "")
				if err != nil {
					return err
				}
			}

			target, err := resolveDeployTarget(ctx, client, appID, enclaveID, location)
			if err != nil {
				return err
			}

			// 2. Approve (vault-backed apps only): stage -> show -> confirm -> promote.
			// A handle is present only once the app has been deployed before, i.e.
			// this is an upgrade; the first deploy fills the key and needs no approval.
			if output.Str(app, "vault_key_handle") != "" {
				// The measurement is the host the app runs on (an instance's
				// enclave id is its instance id).
				enc := target.HostEnclaveID()
				if enc == "" {
					if enc, err = resolveEnclaveRef(ctx, client, appID, ""); err != nil {
						return err
					}
				}
				staged, serr := client.StageProfile(ctx, appID, vid, enc)
				if serr != nil {
					return serr
				}
				if !env.Quiet && env.Format == "table" {
					fmt.Fprintf(cmd.ErrOrStderr(), "staged %v/%v vaults\n", staged["staged"], staged["quorum"])
				}
				if !cmd.Flags().Changed("pending") {
					id, ierr := pendingFor(ctx, client, appID, vid, staged)
					if ierr != nil {
						return ierr
					}
					pendingID = id
				}
				pend, perr := client.ListPending(ctx, appID, vid)
				if perr != nil {
					return perr
				}
				if err := showPending(cmd, env, pend, !yes); err != nil {
					return err
				}
				if !yes {
					ok, cErr := confirm(cmd, env, fmt.Sprintf("Promote pending #%d for %s? This authorises the data key for the new version.", pendingID, args[0]))
					if cErr != nil {
						return cErr
					}
					if !ok {
						return fmt.Errorf("aborted")
					}
				}
				if _, prerr := promoteWithStepUp(cmd, env, client, appID, vid, pendingID); prerr != nil {
					return prerr
				}
				if !env.Quiet {
					output.Success(cmd.ErrOrStderr(), "approved")
				}
			}

			// 3. Deploy. The server gate verifies the measurement is promoted and
			// stops the running version before starting the new one (no overlap).
			dep, derr := client.DeployVersion(ctx, appID, vid, target.EnclaveID, target.Location, "", "", target.InstanceID, 0)
			if derr != nil {
				return derr
			}
			if !watch {
				return output.Emit(env.Format, dep, func() output.Table {
					return kvTable(dep, []string{"id", "status", "enclave_host", "hostname"})
				})
			}
			return watchDeployment(cmd, client, env, appID, output.Str(dep, "id"))
		},
	}
	cmd.Flags().String("commit-url", "", "GitHub commit URL (github apps)")
	cmd.Flags().String("image", "", "container image ref (package apps)")
	cmd.Flags().String("channel", "", "cloud-image channel (cloud_image apps)")
	cmd.Flags().String("version", "", "semver to assign (vX.Y.Z; default auto-bump patch)")
	cmd.Flags().StringVar(&location, "location", "", "deploy location code (default: where the app runs now; see 'apps locations')")
	cmd.Flags().StringVar(&enclaveID, "enclave", "", "explicit enclave id, a platform admin override (default: where the app runs now)")
	cmd.Flags().IntVar(&pendingID, "pending", 0, "pending profile id to promote (default: the one just staged)")
	addOneByOneFlag(cmd)
	cmd.Flags().BoolVar(&yes, "yes", false, "do not prompt before promoting")
	cmd.Flags().BoolVar(&watch, "watch", false, "poll until the deployment is active or failed")
	return cmd
}

// hasVersionSource reports whether any new-version source flag was provided.
func hasVersionSource(cmd *cobra.Command) bool {
	for _, f := range []string{"commit-url", "image", "channel"} {
		if v, _ := cmd.Flags().GetString(f); v != "" {
			return true
		}
	}
	return false
}

// newAppsRotateKeyCmd rotates a vault-backed app's volume encryption key.
func newAppsRotateKeyCmd() *cobra.Command {
	var enclaveID string
	var certDomains []string
	var yes bool
	cmd := &cobra.Command{
		Use:   "rotate-key <app> [version]",
		Short: "Rotate a vault-backed app's data encryption key (online, no data re-encryption)",
		Long: `Rotates the vault-held key that wraps your app's encrypted volume. This is key
hygiene, NOT an upgrade: the data on disk is never re-encrypted and the app stays
running. The platform provisions a new key generation, re-keys the volume's LUKS
keyslots from the old key to the new (both open the volume across the switch, so
no failure can lock your data), advances the key handle, and retires the old
generation.

Use it on a schedule, or after a suspected exposure of a vault share. The app
must be running on the target enclave (its live measurement is what the new key
generation authorises).

For an app with its own domains the new key also means a new certificate
account. The command shows the domains and what that does, and asks;
--accept-new-certificate-account names the domains to accept without a prompt.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			// Without a version, the one that runs: the key is bound to that image.
			var vid string
			if ref := argOr(args, 1, ""); ref != "" {
				vid, err = resolveVersionRef(ctx, client, appID, ref)
			} else if vid, err = runningVersion(ctx, client, appID); err == nil && !env.Quiet {
				fmt.Fprintf(cmd.ErrOrStderr(), "Rotating for the running version %s\n", vid)
			}
			if err != nil {
				return err
			}
			enc, err := resolveEnclaveRef(ctx, client, appID, enclaveID)
			if err != nil {
				return err
			}
			if !yes {
				ok, cErr := confirm(cmd, env, fmt.Sprintf("Rotate the data encryption key for %s? The app keeps running and data is preserved.", args[0]))
				if cErr != nil {
					return cErr
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}
			var res map[string]interface{}
			ca := certAccount{cmd: cmd, env: env, named: certDomains}
			err = ca.change(func(accepted bool) (err error) {
				res, err = client.RotateKey(ctx, appID, vid, enc, accepted)
				return err
			})
			if err != nil {
				return err
			}
			deleteOldKey(cmd, env, client, appID, res)
			if !env.Quiet && env.Format == "table" {
				if nh := output.Str(res, "new_handle"); nh != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "rotated to %s\n", output.Cell(nh))
				}
				if warn := output.Str(res, "warning"); warn != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", output.Clean(warn))
				}
			}
			return output.Emit(env.Format, res, func() output.Table {
				return kvTable(res, []string{"rotated", "old_handle", "new_handle", "warning"})
			})
		},
	}
	cmd.Flags().StringVar(&enclaveID, "enclave", "", "enclave the app runs on (default: the only compatible one)")
	cmd.Flags().BoolVar(&yes, "yes", false, "rotate without an interactive confirmation")
	addCertAccountFlag(cmd, &certDomains)
	return cmd
}

// newAppsExportKeyCmd exports a vault-backed app's data encryption key to a
// local file (the owner taking their key out — portability / escrow).
func newAppsExportKeyCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "export-key <app>",
		Short: "Export your app's data encryption key to a local file (DANGEROUS)",
		Long: `Exports the vault-held key that protects your app's encrypted storage and writes
the raw key to a local file. The vaults each return only their share; the key is
reconstructed on your machine. This is YOUR key — export it for escrow, backup,
or to move your data off-platform.

DANGER: this writes raw key material to disk. The material is never printed and
never leaves your machine through this CLI. Depending on policy, export may
require a fresh WebAuthn step-up from your wallet/passkey.

Only a key created exportable can be exported ('apps create --exportable'), and
then only by its owner and the members the owner chose. The command reads the
key's rules first and says so before any approval is asked.

The file is written with 0600 permissions; the command prints only the path and
a fingerprint, never the key.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if out == "" {
				return fmt.Errorf("--out <file> is required (the key is written to a local file only)")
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
			target, err := client.GetVaultExportTarget(ctx, appID)
			if err != nil {
				return err
			}
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			claims, err := auth.Claims(tok)
			if err != nil {
				return err
			}
			sub, _ := claims["sub"].(string)
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			vaultTok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, target.OIDCAudience)
			if err != nil {
				return err
			}
			// Read the key's rules before any approval is asked: say plainly
			// when nobody, or not this caller, can export it.
			refusal, unread := secrets.ExportPrecheck(ctx, target, vaultTok, attTok, env.Cfg.Issuer, sub)
			if refusal != nil {
				return refusal
			}
			if unread != nil && !env.Quiet {
				fmt.Fprintf(cmd.ErrOrStderr(), "Could not read the key's rules first (%v); the vaults decide.\n", unread)
			}

			material, res, err := secrets.Export(ctx, secrets.ExportParams{
				Issuer: env.Cfg.Issuer, Bearer: vaultTok, Audience: target.OIDCAudience, Sub: sub, Handle: target.Handle,
				Endpoints: target.Endpoints, Threshold: target.Threshold,
				MRENCLAVE: target.MRENCLAVE, AttServer: target.AttestationServer, AttToken: attTok,
				// Assert nil = the human ceremony (wallet push, browser
				// fallback), the same one `apps versions promote` drives.
				RequireStepUp: target.RequireStepUp,
				DisplayName:   appFriendlyName(ctx, client, appID),
				Out:           cmd.ErrOrStderr(), Open: secrets.OpenBrowser,
				GenerationSize: secrets.AppDEKGenerationSize,
			})
			if err != nil {
				return err
			}
			werr := os.WriteFile(out, material, 0o600)
			for i := range material {
				material[i] = 0
			}
			if werr != nil {
				return fmt.Errorf("write %s: %w", out, werr)
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Wrote %s (%d/%d vaults, %s)",
					out, res.Retrieved, res.Total, res.Fingerprint)
			}
			return output.Emit(env.Format, map[string]interface{}{
				"handle": res.Handle, "path": out, "fingerprint": res.Fingerprint,
				"vaults": res.Retrieved, "written": true,
			}, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"handle", res.Handle},
					{"path", out},
					{"fingerprint", res.Fingerprint},
				}}
			})
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "write the raw key to this local file (required)")
	return cmd
}

// versionLabel renders a human version label: "<semver> · <src>:<short> · <date>"
// (e.g. "v1.2.3 · git:a1b2c3d · 23 Jun 2026"). Shared by `versions list` and the
// upgrade/deploy output (the enclave-upgrade plan, D). Falls back gracefully when
// fields are missing.
func versionLabel(v map[string]interface{}) string {
	sv := output.Str(v, "semver")
	if sv == "" {
		if n := output.Str(v, "version_number"); n != "" {
			sv = "v" + n
		}
	}
	src, hash := versionSrcHash(v)
	parts := make([]string, 0, 3)
	if sv != "" {
		parts = append(parts, sv)
	}
	if src != "" && hash != "" {
		parts = append(parts, src+":"+hash)
	}
	if d := shortDate(output.Str(v, "created_at")); d != "" {
		parts = append(parts, d)
	}
	return strings.Join(parts, " · ")
}

// versionSrcHash returns the source prefix (git/pkg/img/wasm) and a short
// identifier for a version.
func versionSrcHash(v map[string]interface{}) (string, string) {
	if c := output.Str(v, "github_commit"); c != "" {
		return "git", shortHash(c)
	}
	img := output.Str(v, "container_image")
	if strings.HasPrefix(img, "cloud-image:") {
		segs := strings.Split(img, ":")
		return "img", segs[len(segs)-1]
	}
	if img != "" {
		return "pkg", shortImageRef(img)
	}
	if h := output.Str(v, "cwasm_hash"); h != "" {
		return "wasm", shortHash(h)
	}
	return "", ""
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 7 {
		return h[:7]
	}
	return h
}

func shortImageRef(img string) string {
	if i := strings.Index(img, "@sha256:"); i >= 0 {
		return shortHash(img[i+len("@sha256:"):])
	}
	// No digest: show the tag (the ':' after the last path '/', so host:port is ignored).
	if i := strings.LastIndex(img, ":"); i >= 0 && i > strings.LastIndex(img, "/") {
		return img[i+1:]
	}
	return img
}

func shortDate(s string) string {
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Format("2 Jan 2006")
	}
	return ""
}

// newAppsMigrateConstellationCmd moves a vault-backed app's key onto a new
// constellation without re-encrypting data (graceful vault rotation).
func newAppsMigrateConstellationCmd() *cobra.Command {
	var target string
	var certDomains []string
	var yes bool
	cmd := &cobra.Command{
		Use:   "migrate-constellation <app>",
		Short: "Move a vault-backed app's data key onto a new vault constellation (online, no re-encrypt)",
		Long: `Migrates the vault key that wraps your app's encrypted volume from its current
constellation onto another one — the safe form of a vault (MRENCLAVE) rotation.
The platform reserves a new key on the target constellation, re-keys the volume's
LUKS slots from the old key to the new (both open the volume across the switch, so
no failure can lock your data), advances the pointer, and retires the old key on
the old constellation. The data on disk is never re-encrypted and the app keeps
running. Defaults to the currently-active constellation.

For an app with its own domains the new key also means a new certificate
account. The command shows the domains and what that does, and asks;
--accept-new-certificate-account names the domains to accept without a prompt.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			if !yes {
				ok, cErr := confirm(cmd, env, fmt.Sprintf("Migrate %s's data key to the %s constellation? The app keeps running and data is preserved.", args[0], ifElse(target == "", "active", target)))
				if cErr != nil {
					return cErr
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}
			var res map[string]interface{}
			ca := certAccount{cmd: cmd, env: env, named: certDomains}
			err = ca.change(func(accepted bool) (err error) {
				res, err = client.MigrateConstellation(cmd.Context(), appID, target, accepted)
				return err
			})
			if err != nil {
				return err
			}
			deleteOldKey(cmd, env, client, appID, res)
			if !env.Quiet && env.Format == "table" {
				if w := output.Str(res, "warning"); w != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", output.Clean(w))
				}
			}
			return output.Emit(env.Format, res, func() output.Table {
				return kvTable(res, []string{"migrated", "from_constellation", "to_constellation", "old_handle", "new_handle", "reason", "warning"})
			})
		},
	}
	cmd.Flags().StringVar(&target, "to", "", "target constellation id (default: the active constellation)")
	cmd.Flags().BoolVar(&yes, "yes", false, "migrate without an interactive confirmation")
	addCertAccountFlag(cmd, &certDomains)
	return cmd
}

// truncHex shortens a long hex string for table display.
func truncHex(s string) string {
	if len(s) > 20 {
		return s[:20] + "…"
	}
	return s
}

// egressCell is a profile's network rules (OID 5.3) for a table cell: the
// rules, "none" when the profile has none, blank from a control plane that
// does not list them.
func egressCell(m map[string]interface{}) string {
	v, ok := m["egress"].(string)
	switch {
	case !ok:
		return ""
	case v == "":
		return "none"
	}
	return output.VisibleLine(v)
}

// boolYes renders a JSON bool as a tick / blank for a table cell.
func boolYes(v interface{}) string {
	if b, _ := v.(bool); b {
		return "yes"
	}
	return ""
}

func newAppsMeasurementsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "measurements <app>",
		Short: "List the TEE measurements authorised on the app's vault key (old versions can still unwrap it)",
		Long: `Each time a new app/enclave version is promoted, its measurement is ADDED to the
key policy; the previous ones are not removed automatically. So a retired version
can still reconstruct (unwrap) the key until you retire its measurement. This
lists the authorised measurements, marks the one your current running deployment
uses, and flags which are older versions you can retire now (see
'apps retire-measurement'). The WORKLOAD_DIGEST identifies each app-code version.
RUNNING marks the profile the running deployment is on; PROFILE_DIGEST names
exactly one profile (for 'apps retire-measurement --profile-digest'), and EGRESS
is its network rules (OID 5.3), which tell apart two profiles of the same build
and runtime.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			res, err := client.AppMeasurements(cmd.Context(), appID)
			if err != nil {
				return err
			}
			list, _ := res["measurements"].([]interface{})
			if !env.Quiet && env.Format == "table" {
				if n, ok := res["retirable_count"].(float64); ok && n > 0 {
					fmt.Fprintf(cmd.ErrOrStderr(), "%d older measurement(s) still authorised — retire with 'apps retire-measurement %s <digest>'\n", int(n), args[0])
				}
			}
			return output.Emit(env.Format, res, func() output.Table {
				rows := make([][]string, 0, len(list))
				for _, m := range list {
					mm, _ := m.(map[string]interface{})
					rows = append(rows, []string{
						output.Str(mm, "workload_digest"),
						truncHex(output.Str(mm, "mrtd")),
						boolYes(mm["current"]),
						boolYes(mm["running_profile"]),
						boolYes(mm["retirable"]),
						output.Str(mm, "profile_digest"),
						egressCell(mm),
					})
				}
				return output.Table{Headers: []string{"WORKLOAD_DIGEST", "MRTD", "CURRENT", "RUNNING", "RETIRABLE", "PROFILE_DIGEST", "EGRESS"}, Rows: rows}
			})
		},
	}
	return cmd
}

func newAppsRetireMeasurementCmd() *cobra.Command {
	var yes bool
	var mrtd, rtmr1, rtmr2, profileDigest string
	cmd := &cobra.Command{
		Use:   "retire-measurement <app> [<workload-digest>] [--mrtd <hex> --rtmr1 <hex> --rtmr2 <hex>] [--profile-digest <hex>]",
		Short: "Revoke a superseded version's access to the app's vault key",
		Long: `Removes an OLDER version's measurement from the app's vault key policy so that
version can no longer reconstruct (unwrap) the key — closing the door on key
extraction with a retired build. Get the digest from 'apps measurements'.

With the workload digest alone, every profile of that build is removed. With
--mrtd, --rtmr1 and --rtmr2 as well, exactly the one profile of that build on
that runtime is removed: use it to drop a running build's profiles for an OLDER
runtime, which runtime upgrades leave behind.

With --profile-digest (the PROFILE_DIGEST 'apps measurements' shows), exactly
the one profile with that digest is removed, and the workload digest and
runtime measurement may be left out (any given must agree). Use it to tell
apart two profiles of the same build and runtime that differ only by their
network rules (EGRESS): the twin the running deployment does not attest can
be retired, the one it attests stays.

The CURRENT running version can never be retired: deploy and confirm the new
version healthy first (so it holds the key), then retire the old one. The
profile the app is running on cannot be retired either, nor the last remaining
measurement (it would make the key unusable).`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			byDigest := profileDigest != ""
			if len(args) < 2 && !byDigest {
				return fmt.Errorf("name the build's workload digest, or one profile with --profile-digest")
			}
			if byDigest && !isHex64(profileDigest) {
				return fmt.Errorf("--profile-digest is 64 hex characters, as 'apps measurements' shows it")
			}
			byProfile := mrtd != "" || rtmr1 != "" || rtmr2 != ""
			if byProfile && (mrtd == "" || rtmr1 == "" || rtmr2 == "") {
				return fmt.Errorf("a profile is named by --mrtd, --rtmr1 and --rtmr2 together")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			digest := argOr(args, 1, "")
			profile := api.RetiredProfile{ProfileDigest: profileDigest, WorkloadDigest: digest, MRTD: mrtd, RTMR1: rtmr1, RTMR2: rtmr2}
			// The control plane must retire the way the CLI checks, before
			// anything is asked of the owner.
			mode := "digest_all"
			if byProfile {
				mode = "profile"
			}
			if byDigest {
				mode = "profile_digest"
				byProfile = true
			}
			if err := requireRetireMode(cmd, client, appID, mode); err != nil {
				return err
			}
			if byProfile {
				if err := refuseRunningProfile(cmd, client, appID, profile); err != nil {
					return err
				}
			}
			question := fmt.Sprintf("Retire every profile of build %s from %s's vault key? That build will no longer be able to unwrap the key.", truncHex(digest), args[0])
			summary := "Stop releasing this key to the build with workload digest " + truncHex(digest)
			if byProfile {
				question = fmt.Sprintf("Retire the profile of build %s on runtime MRTD %s from %s's vault key?", truncHex(digest), truncHex(mrtd), args[0])
				summary = "Stop releasing this key to build " + truncHex(digest) + " on the older runtime MRTD " + truncHex(mrtd)
			}
			if byDigest {
				rules := profileEgress(cmd, client, appID, profileDigest)
				question = fmt.Sprintf("Retire the one profile %s (network rules, as the control plane lists them: %s) from %s's vault key?", truncHex(profileDigest), rules, args[0])
				summary = "Stop releasing this key to the one profile " + truncHex(profileDigest)
			}
			if !yes {
				ok, cErr := confirm(cmd, env, question)
				if cErr != nil {
					return cErr
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}
			// The key's own rule decides the approval: a binding v2 approval
			// of the exact new policy, or none.
			res, err := changeKeyPolicy(cmd, env, client, appID, keyPolicyChange{
				summary: summary,
				expect: func(current json.RawMessage) (json.RawMessage, error) {
					if byDigest {
						return secrets.ExpectRetireProfileDigest(current, profileDigest, secrets.RetiredProfile{WorkloadDigest: digest, MRTD: mrtd, RTMR1: rtmr1, RTMR2: rtmr2})
					}
					if byProfile {
						return secrets.ExpectRetireProfile(current, secrets.RetiredProfile{WorkloadDigest: digest, MRTD: mrtd, RTMR1: rtmr1, RTMR2: rtmr2})
					}
					return secrets.ExpectRetire(current, digest)
				},
				call: func(c *api.Client, newPolicy json.RawMessage) (map[string]interface{}, error) {
					if byProfile {
						return c.RetireProfile(cmd.Context(), appID, profile, newPolicy)
					}
					if len(newPolicy) != 0 {
						return c.RetireMeasurementApproved(cmd.Context(), appID, digest, newPolicy)
					}
					return c.RetireMeasurement(cmd.Context(), appID, digest)
				},
			})
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Retired %s", ifElse(byDigest, "profile "+truncHex(profileDigest), "measurement "+truncHex(digest)))
			}
			return output.Emit(env.Format, res, func() output.Table {
				return kvTable(res, []string{"retired", "retired_profile", "retired_profiles", "all_succeeded", "checked", "warning"})
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	cmd.Flags().StringVar(&mrtd, "mrtd", "", "retire only the profile on this runtime MRTD (with --rtmr1 and --rtmr2)")
	cmd.Flags().StringVar(&rtmr1, "rtmr1", "", "the profile's RTMR1")
	cmd.Flags().StringVar(&rtmr2, "rtmr2", "", "the profile's RTMR2")
	cmd.Flags().StringVar(&profileDigest, "profile-digest", "", "retire exactly the one profile with this PROFILE_DIGEST from 'apps measurements' (64 hex)")
	return cmd
}

// isHex64 reports whether s is 64 hex characters (a SHA-256).
func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// profileEgress is the network rules /measurements lists for the profile
// with digest pd: "none" when it has none, "unknown" when it cannot be read.
func profileEgress(cmd *cobra.Command, client *api.Client, appID, pd string) string {
	m, err := client.AppMeasurements(cmd.Context(), appID)
	if err != nil {
		return "unknown"
	}
	list, _ := m["measurements"].([]interface{})
	for _, x := range list {
		e, _ := x.(map[string]interface{})
		if d, _ := e["profile_digest"].(string); strings.EqualFold(d, pd) {
			if eg, _ := e["egress"].(string); eg != "" {
				return output.VisibleLine(eg)
			}
			return "none"
		}
	}
	return "unknown"
}

// ifElse returns a when cond, else b.
func ifElse(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// argOr returns args[i] when present, else def.
func argOr(args []string, i int, def string) string {
	if i < len(args) {
		return args[i]
	}
	return def
}

// resolveVersionRef resolves a version ref (id or version number) to its id,
// defaulting to the latest version when ref is empty.
func resolveVersionRef(ctx context.Context, client *api.Client, appID, ref string) (string, error) {
	vs, err := client.ListVersions(ctx, appID)
	if err != nil {
		return "", err
	}
	if len(vs) == 0 {
		return "", fmt.Errorf("app has no versions")
	}
	if ref == "" {
		// The newest version, whatever order the control plane lists them in
		// (newest first).
		newest := api.NewestVersionID(vs)
		if newest == "" {
			return "", fmt.Errorf("the app's versions carry no version number: name the version")
		}
		return newest, nil
	}
	for _, v := range vs {
		if output.Str(v, "id") == ref || output.Str(v, "version_number") == ref {
			return output.Str(v, "id"), nil
		}
	}
	return "", fmt.Errorf("version %q not found", ref)
}

// runningVersion is the version the app's active deployment runs. A key is
// rotated for the image that runs, so no running deployment, or several
// running different versions, is an error to resolve by naming the version.
func runningVersion(ctx context.Context, client *api.Client, appID string) (string, error) {
	return client.RunningVersionID(ctx, appID)
}

// resolveEnclaveRef picks the enclave a version is measured on: the flag if
// set, else the host the app runs on now (its data lives there, and a
// dedicated instance is never in the compatible list), else the single
// compatible enclave, else an error asking for --enclave.
func resolveEnclaveRef(ctx context.Context, client *api.Client, appID, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	deps, err := client.ListDeployments(ctx, appID)
	if err != nil {
		return "", err
	}
	if cur := api.CurrentDeployment(deps); cur != nil {
		return output.Str(cur, "enclave_id"), nil
	}
	encs, err := client.CompatibleEnclaves(ctx, appID)
	if err != nil {
		return "", err
	}
	switch len(encs) {
	case 1:
		return output.Str(encs[0], "id"), nil
	case 0:
		return "", fmt.Errorf("no compatible enclaves; pass --enclave <id>")
	default:
		return "", fmt.Errorf("multiple compatible enclaves; pass --enclave <id>")
	}
}

// resolveDeployTarget is where `apps update` deploys: --enclave (an explicit
// override) or --location as given, else where the app runs now.
func resolveDeployTarget(ctx context.Context, client *api.Client, appID, enclaveFlag, locationFlag string) (api.DeployTarget, error) {
	switch {
	case enclaveFlag != "":
		return api.DeployTarget{EnclaveID: enclaveFlag}, nil
	case locationFlag != "":
		return api.DeployTarget{Location: locationFlag}, nil
	}
	return client.ResolveUpgradeTarget(ctx, appID)
}

func newVersionsStageCmd() *cobra.Command {
	var enclaveID, release string
	var confirmSurfaces bool
	c := &cobra.Command{
		Use:   "stage <app> [version]",
		Short: "Stage the new measurement for a version on the vault constellation (owner-only)",
		Long: `Proposes the measurement (enclave MRTD + image digest) that a later promote will authorise. Staging grants no key access on its own. Needed when an enclave or app upgrade changes the measurement of a vault-backed app.

With --release <tag>, stages the measurement the app will have once its enclave
runs that OS release (the live MRTD with the release's predicted RTMRs), so the
key can be promoted BEFORE a host roll and the app comes back on its own at boot.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			vid, err := resolveVersionRef(cmd.Context(), client, appID, argOr(args, 1, ""))
			if err != nil {
				return err
			}
			enc, err := resolveEnclaveRef(cmd.Context(), client, appID, enclaveID)
			if err != nil {
				return err
			}
			// The platform refuses a version whose manifest was not read, or
			// that drops a network block unconfirmed: say what to do about it.
			if m, err := client.VersionManifest(cmd.Context(), appID, vid); err == nil {
				if n := manifestNote(m, args[0], argOr(args, 1, vid)); n != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "note: this version's manifest: %s\n", n)
				}
			}
			// A version that adds routes served in the clear is staged only once
			// an owner confirms them (surfaces.go); the platform asks, we relay.
			res, err := withSurfacesConfirmation(cmd, env, client, appID, vid, confirmSurfaces, func() (map[string]interface{}, error) {
				return client.StageProfileForRelease(cmd.Context(), appID, vid, enc, release)
			})
			if err != nil {
				return err
			}
			return emitFanout(cmd, env, res, "staged")
		},
	}
	c.Flags().StringVar(&enclaveID, "enclave", "", "target enclave id (default: the only compatible one)")
	c.Flags().StringVar(&release, "release", "", "stage for the OS release the enclave is about to roll to (a release tag, or its https URL)")
	c.Flags().BoolVar(&confirmSurfaces, "confirm-surfaces", false, "confirm without prompting that the routes this version serves in the clear carry no personal data")
	return c
}

func newVersionsPendingCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "pending <app> [version]",
		Short: "Show staged-but-unpromoted profiles and per-vault progress (owner-only)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			vid, err := resolveVersionRef(cmd.Context(), client, appID, argOr(args, 1, ""))
			if err != nil {
				return err
			}
			res, err := client.ListPending(cmd.Context(), appID, vid)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, res, func() output.Table {
				rows := [][]string{}
				if vs, ok := res["vaults"].([]interface{}); ok {
					for _, v := range vs {
						m, _ := v.(map[string]interface{})
						rows = append(rows, []string{
							output.Str(m, "vault"), output.Str(m, "ok"),
							output.Str(m, "pending_id"), output.Str(m, "error"),
						})
					}
				}
				return output.Table{Headers: []string{"VAULT", "OK", "PENDING", "ERROR"}, Rows: rows}
			})
		},
	}
}

// promoteWithStepUp promotes pendingID for (appID, vid), with the approvals
// the app's vault key asks for on promote (its policy, read from its vaults):
//
//   - an operation-bound step-up: the owner's binding v2 approval is the
//     bearer the control plane forwards to the vaults;
//   - an Approvals condition naming the owner (a key owned at a provider):
//     the owner's approval goes as a Relayed proof;
//   - pinned security keys: their proofs, given with --approval-proof, are
//     checked here against the build every vault holds staged, and a request
//     is written for any missing one before the owner is asked anything;
//   - pinned wallet holders: each holder's phone approves the same promote,
//     after the vaults are brought up to date with the holder's record.
//
// Proofs go to the control plane with the promote, which passes them to the
// vaults in binding.approvals. A key that asks for none is promoted with the
// ordinary owner bearer.
func promoteWithStepUp(cmd *cobra.Command, env *Env, client *api.Client, appID, vid string, pendingID int) (map[string]interface{}, error) {
	ctx := cmd.Context()
	tgt, err := client.GetVaultExportTarget(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("resolve vault key for step-up: %w", err)
	}
	// Issued for the audience the key's vaults accept, which the control
	// plane forwards it to.
	audience, err := vaultApprovalAudience(tgt.OIDCAudience)
	if err != nil {
		return nil, err
	}
	// The key's own policy says whether promote takes an approval; binding v2
	// names the constellation's members, read from the vaults themselves.
	vaultTok, _ := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	target := secrets.KeyTarget{Handle: tgt.Handle, Endpoints: tgt.Endpoints,
		MRENCLAVE: tgt.MRENCLAVE, AttServer: tgt.AttestationServer, AttToken: attTok, Bearer: vaultTok}
	// A promote that stopped part way leaves one vault a version behind;
	// approving anything is refused until it catches up, so it is finished
	// first, on that vault only (splitPromote).
	splitDir := &api.VaultDirectory{Endpoints: tgt.Endpoints, MRENCLAVE: tgt.MRENCLAVE, AttestationServer: tgt.AttestationServer, OIDCAudience: tgt.OIDCAudience}
	if res, handled, serr := splitPromote(cmd, env, splitDir, audience, vaultTok, attTok, tgt.Handle, pendingID); handled {
		return res, serr
	}
	// The app's TEE key (its F5 key) staged for this release is promoted on
	// the same card as its data key (promoteWithTeeKeys).
	// A TEE key is promoted only to exactly the profile staged on the data key
	// for this release, read here before anything is promoted.
	var teeOps []*approvalOp
	var want vault.AttestationProfile
	if held, perr := secrets.ReadMemberPending(ctx, splitDir, vaultTok, attTok, tgt.Handle, uint32(pendingID)); perr == nil {
		var werr error
		if want, werr = secrets.SameStagedProfile(held, uint32(pendingID)); werr != nil {
			return nil, werr
		}
		if teeOps, err = teeKeyPromoteOps(cmd, env, client, appID, vid, splitDir, audience, attTok, stagedOnDataKey(want)); err != nil {
			return nil, err
		}
		if len(teeOps) > 0 {
			showTeeKeyRelease(cmd.ErrOrStderr(), want, teeOps)
		}
	} else if states, serr := secrets.ReadTeeKeyStates(ctx, splitDir, vaultTok, attTok, tgt.Handle); serr == nil && noneStaged(states, pendingID) {
		// The data key holds nothing staged as pendingID on any member: its
		// release was promoted without its TEE keys. They follow it, each to
		// its own staged build, only one the data key holds live.
		return promoteTeeKeysToLive(cmd, env, client, appID, vid, pendingID, splitDir, audience, attTok, tgt.Handle, states)
	}
	dataKey := func() (map[string]interface{}, error) {
		return promoteDataKey(cmd, env, client, appID, vid, pendingID, tgt, audience, vaultTok, attTok, target)
	}
	if len(teeOps) > 0 {
		return promoteWithTeeKeys(cmd, env, client, appID, vid, pendingID, tgt, audience, target, want, teeOps, dataKey)
	}
	return dataKey()
}

// noneStaged says no member of a key holds pendingID staged.
func noneStaged(states []secrets.TeeKeyState, pendingID int) bool {
	if len(states) == 0 {
		return false
	}
	for _, s := range states {
		for _, p := range s.Pending {
			if p.ID == uint32(pendingID) {
				return false
			}
		}
	}
	return true
}

// promoteDataKey promotes the app's data key alone, with whatever approval
// its policy asks for.
func promoteDataKey(cmd *cobra.Command, env *Env, client *api.Client, appID, vid string, pendingID int,
	tgt *api.VaultExportTarget, audience, vaultTok, attTok string, target secrets.KeyTarget) (map[string]interface{}, error) {
	ctx := cmd.Context()
	binding, ids, _, err := secrets.KeyApproval(ctx, target, vault.OpPromoteProfile)
	if err != nil {
		if !tgt.RequireStepUp {
			// As before: a key the platform marks as needing no step-up,
			// whose policy cannot be read here, is promoted plainly and
			// its vaults decide.
			return client.PromoteProfile(ctx, appID, vid, pendingID, nil)
		}
		return nil, err
	}
	if binding == 0 {
		// The key's policy asks for no approval on promote.
		return client.PromoteProfile(ctx, appID, vid, pendingID, nil)
	}
	plan, raw, err := secrets.ReadConsentPlan(ctx, target, vault.OpPromoteProfile)
	if err != nil {
		return nil, err
	}
	digest, policyVersion, err := pendingStepUpBinding(ctx, client, appID, vid, pendingID)
	if err != nil {
		return nil, err
	}
	// Advisory context so the approver's wallet shows what they are approving —
	// the app's friendly name and the target version/source — instead of only a
	// hex digest. Best-effort: a lookup failure just omits that hint.
	actx := promoteApprovalContext(ctx, client, appID, vid)
	// What the approver's wallet checks the digest against, read from the
	// vaults.
	staged, policy, err := secrets.ReadPromoteProfiles(ctx, target, digest)
	if err != nil {
		return nil, err
	}
	if actx, err = secrets.WithPromoteProfiles(actx, staged, policy); err != nil {
		return nil, err
	}
	a := secrets.ApprovalV2{
		Operation: vault.BindPromote, Handle: tgt.Handle, Target: digest, PolicyVersion: uint64(policyVersion),
		Identities: ids, Audience: audience, Context: actx, PendingID: uint32(pendingID),
	}
	// Pinned security keys first: their proofs must be in hand before the
	// owner is asked anything (wire formats §15.13). Their approver computes
	// the target from the build the vaults hold staged; so does this check.
	pctx, err := approvalProofContext(cmd)
	if err != nil {
		return nil, err
	}
	var proofs []vault.ApprovalEntry
	slots, err := secrets.CredentialsFor(raw, string(vault.OpPromoteProfile))
	if err != nil {
		return nil, err
	}
	if len(slots) > 0 {
		dir := &api.VaultDirectory{Endpoints: tgt.Endpoints, MRENCLAVE: tgt.MRENCLAVE, AttestationServer: tgt.AttestationServer, OIDCAudience: tgt.OIDCAudience}
		held, err := secrets.ReadMemberPending(ctx, dir, vaultTok, attTok, tgt.Handle, uint32(pendingID))
		if err != nil {
			return nil, err
		}
		if err := samePendingDigest(held, digest, pendingID); err != nil {
			return nil, err
		}
		if proofs, err = secrets.CredentialApprovals(pctx, target, vault.OpPromoteProfile, a, cmd.ErrOrStderr()); err != nil {
			return nil, err
		}
	}
	// Pinned wallet holders: each one's phone approves the same promote,
	// after the security keys and before the owner (wire formats §13.3).
	approve, fetch := holderApprovers(cmd, env)
	holders, err := secrets.HolderApprovals(ctx, target, vault.OpPromoteProfile, a, approve, fetch, cmd.ErrOrStderr())
	if errors.Is(err, secrets.ErrDeclined) {
		return nil, fmt.Errorf("%w: nothing was promoted", err)
	}
	if err != nil {
		return nil, err
	}
	proofs = append(proofs, holders...)
	sc := *client
	if plan.StepUp || plan.OwnerRelayed {
		bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
		if err != nil {
			return nil, err
		}
		oa := a
		if !plan.StepUp {
			oa.IssuerIndex = plan.OwnerIndex
		}
		owner, err := secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, oa, secrets.OpenBrowser, cmd.ErrOrStderr())
		if errors.Is(err, secrets.ErrDeclined) {
			return nil, fmt.Errorf("%w: nothing was promoted", err)
		}
		if err != nil {
			return nil, err
		}
		if plan.StepUp {
			// The step-up token carries the owner sub AND the operation-bound
			// webauthn proof, so it satisfies both the owner principal and the
			// OidcStepUp condition in one bearer. Swap it in only for this
			// promote call.
			sc.Token = owner
		} else {
			proofs = append(proofs, secrets.OwnerRelayedEntry(owner))
		}
	}
	var approvals json.RawMessage
	if len(proofs) > 0 {
		if approvals, err = json.Marshal(proofs); err != nil {
			return nil, err
		}
	}
	return sc.PromoteProfile(ctx, appID, vid, pendingID, approvals)
}

// samePendingDigest checks that every vault holds, as staged build pendingID,
// the build whose digest the platform gave: what a security key approved is
// computed from what the vaults hold.
func samePendingDigest(held []vault.AttestationProfile, digest string, pendingID int) error {
	if len(held) == 0 {
		return fmt.Errorf("no vault holds staged build #%d", pendingID)
	}
	for _, p := range held {
		if vault.ProfileBindingDigest(p) != digest {
			return fmt.Errorf("the platform's digest of staged build #%d is not the one its vaults hold: nothing was promoted", pendingID)
		}
	}
	return nil
}

// appFriendlyName returns the name an approver recognises (the display title,
// else the app name), or "" when the lookup fails.
func appFriendlyName(ctx context.Context, client *api.Client, appID string) string {
	return client.AppFriendlyName(ctx, appID)
}

// promoteApprovalContext builds the advisory display context (app friendly name
// + target version label) attached to a promote step-up, so the approver's
// wallet shows what they are approving rather than only a hex digest. All fields
// are best-effort — a lookup failure just yields a thinner card, never an error
// (the operation itself is unaffected: context is not part of the vault binding).
func promoteApprovalContext(ctx context.Context, client *api.Client, appID, vid string) map[string]string {
	// app_id + version_id let the approver's wallet query the (public,
	// no-running-enclave) release-provenance endpoint itself, so it can show the
	// published release and a GitHub compare (old→new) link — mgmt-computed, not
	// relayed through this CLI.
	c := map[string]string{"app_id": appID, "version_id": vid}
	if name := appFriendlyName(ctx, client, appID); name != "" {
		c["app_name"] = name
	}
	if vs, err := client.ListVersions(ctx, appID); err == nil {
		for _, v := range vs {
			if output.Str(v, "id") == vid || output.Str(v, "semver") == vid ||
				output.Str(v, "version_number") == vid {
				if lbl := versionLabel(v); lbl != "" {
					c["version"] = lbl
				}
				break
			}
		}
	}
	return c
}

// pendingStepUpBinding pulls the operation-binding inputs (profile_binding_digest
// and the key's current policy_version) for pendingID from the enriched pending
// list, so the step-up token binds this exact promote and nothing else.
func pendingStepUpBinding(ctx context.Context, client *api.Client, appID, vid string, pendingID int) (string, uint32, error) {
	pend, err := client.ListPending(ctx, appID, vid)
	if err != nil {
		return "", 0, err
	}
	vaults, _ := pend["vaults"].([]interface{})
	for _, v := range vaults {
		vm, _ := v.(map[string]interface{})
		plist, _ := vm["pending"].([]interface{})
		for _, p := range plist {
			pm, _ := p.(map[string]interface{})
			if int(jsonNum(pm["id"])) != pendingID {
				continue
			}
			digest, _ := pm["profile_binding_digest"].(string)
			if digest == "" {
				return "", 0, fmt.Errorf("pending #%d carries no binding digest; the platform may be too old for step-up promote", pendingID)
			}
			return digest, uint32(jsonNum(pm["policy_version"])), nil
		}
	}
	return "", 0, fmt.Errorf("pending profile #%d not found; stage the measurement first", pendingID)
}

// pendingFor is the staged build to promote when --pending is not given: the
// id the stage just answered with, or else the only one the vaults hold for
// the version. None, or several, is refused rather than guessed.
func pendingFor(ctx context.Context, client *api.Client, appID, vid string, staged map[string]interface{}) (int, error) {
	if id, ok := staged["pending_id"].(float64); ok && id >= 0 {
		return int(id), nil
	}
	pend, err := client.ListPending(ctx, appID, vid)
	if err != nil {
		return 0, err
	}
	return onlyPending(pend)
}

// onlyPending is the one pending id a pending list holds, across its vaults.
func onlyPending(pend map[string]interface{}) (int, error) {
	seen := map[int]bool{}
	var ids []string
	vaults, _ := pend["vaults"].([]interface{})
	for _, v := range vaults {
		vm, _ := v.(map[string]interface{})
		plist, _ := vm["pending"].([]interface{})
		for _, p := range plist {
			pm, _ := p.(map[string]interface{})
			f, ok := pm["id"].(float64)
			if !ok || seen[int(f)] {
				continue
			}
			seen[int(f)] = true
			ids = append(ids, fmt.Sprintf("#%d", int(f)))
		}
	}
	switch len(ids) {
	case 0:
		return 0, fmt.Errorf("nothing is staged for this version; stage the measurement first")
	case 1:
		for id := range seen {
			return id, nil
		}
	}
	sort.Strings(ids)
	return 0, fmt.Errorf("several builds are staged (%s); name one with --pending", strings.Join(ids, ", "))
}

// jsonNum coerces a decoded JSON number (float64) to a float, 0 if absent.
func jsonNum(v interface{}) float64 {
	f, _ := v.(float64)
	return f
}

func newVersionsPromoteCmd() *cobra.Command {
	var pendingID int
	c := &cobra.Command{
		Use:   "promote <app> [version]",
		Short: "Promote (approve) a staged measurement so the vault releases the data key to it (owner-only)",
		Long:  `Authorises the new measurement. This is the act that lets the upgraded enclave/app reconstruct the data-encryption key. Only the app owner can promote; the platform cannot.`,
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			vid, err := resolveVersionRef(cmd.Context(), client, appID, argOr(args, 1, ""))
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("pending") {
				if pendingID, err = pendingFor(cmd.Context(), client, appID, vid, nil); err != nil {
					return err
				}
			}
			res, err := promoteWithStepUp(cmd, env, client, appID, vid, pendingID)
			if err != nil {
				return err
			}
			return emitFanout(cmd, env, res, "promoted")
		},
	}
	c.Flags().IntVar(&pendingID, "pending", 0, "pending profile id (stable across vaults; default: the only one staged)")
	addOneByOneFlag(c)
	return c
}

func newVersionsRevokeCmd() *cobra.Command {
	var pendingID int
	c := &cobra.Command{
		Use:   "revoke <app> [version]",
		Short: "Drop a staged-but-unpromoted profile (owner-only)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			vid, err := resolveVersionRef(cmd.Context(), client, appID, argOr(args, 1, ""))
			if err != nil {
				return err
			}
			res, err := client.RevokeProfile(cmd.Context(), appID, vid, pendingID)
			if err != nil {
				return err
			}
			return emitFanout(cmd, env, res, "revoked")
		},
	}
	c.Flags().IntVar(&pendingID, "pending", 0, "pending profile id (default 0)")
	return c
}

func newAppsLocationsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "locations <app>",
		Short: "List the locations this app can be deployed to",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			locs, err := client.DeployLocations(cmd.Context(), appID)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, map[string]interface{}{"locations": locs}, func() output.Table {
				rows := make([][]string, 0, len(locs))
				for _, l := range locs {
					rows = append(rows, []string{
						output.Str(l, "code"), output.Str(l, "label"),
						output.Str(l, "tee_type"), output.Str(l, "provider"),
					})
				}
				return output.Table{Headers: []string{"CODE", "LOCATION", "TEE", "PROVIDER"}, Rows: rows}
			})
		},
	}
}

func newAppsDeployCmd() *cobra.Command {
	var versionID, enclaveID, location, size, tenancy, instance string
	var storageGB int
	var restore string
	var watch, confirmSurfaces bool
	cmd := &cobra.Command{
		Use:   "deploy <app>",
		Short: "Deploy a version to an enclave",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if size != "" {
				slug, serr := normalizeInstanceSize(size)
				if serr != nil {
					return serr
				}
				size = slug
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}

			// Default to the latest version when not specified.
			if versionID == "" {
				vs, err := client.ListVersions(cmd.Context(), appID)
				if err != nil {
					return err
				}
				if len(vs) == 0 {
					return fmt.Errorf("no versions; create one with `apps versions create`, `apps versions upload` or `apps upload`")
				}
				if versionID = api.NewestVersionID(vs); versionID == "" {
					return fmt.Errorf("the app's versions carry no version number: name the version")
				}
			}

			if tenancy != "" && tenancy != "mutualised" && tenancy != "dedicated" {
				return fmt.Errorf("--tenancy must be mutualised or dedicated")
			}
			// --instance targets an existing dedicated instance you own:
			// resolve its id and skip location/tenancy resolution (deploying
			// onto an instance is always dedicated).
			var instanceID string
			if instance != "" {
				instanceID, err = resolveInstanceID(cmd.Context(), client, instance)
				if err != nil {
					return err
				}
			}
			// Placement: adopters pick a location, not an enclave. An
			// explicit --enclave (admin) still wins. Otherwise resolve the
			// location: use --location, or auto-pick when there is exactly
			// one. Dedicated (a provisioned VM or an --instance) needs no
			// location.
			if instanceID == "" && tenancy != "dedicated" && enclaveID == "" && location == "" {
				locs, err := client.DeployLocations(cmd.Context(), appID)
				if err != nil {
					return err
				}
				switch {
				case len(locs) == 1:
					location = output.Str(locs[0], "code")
				case len(locs) == 0:
					return fmt.Errorf("no locations available for this app")
				default:
					codes := make([]string, 0, len(locs))
					for _, l := range locs {
						codes = append(codes, output.Str(l, "code"))
					}
					return fmt.Errorf("multiple locations available; pass --location <%s>", strings.Join(codes, "|"))
				}
			}

			// A version that adds routes served in the clear ships only once an
			// owner confirms them (surfaces.go); the platform asks, we relay.
			dep, err := withSurfacesConfirmation(cmd, env, client, appID, versionID, confirmSurfaces, func() (map[string]interface{}, error) {
				if restore != "" {
					return client.DeployVersionRestoring(cmd.Context(), appID, versionID, enclaveID, location, storageGB, restore)
				}
				return client.DeployVersion(cmd.Context(), appID, versionID, enclaveID, location, size, tenancy, instanceID, storageGB)
			})
			if err != nil {
				return err
			}
			// Surface an oversubscription heads-up (instance deploys only).
			if w := output.Str(dep, "warning"); w != "" && !env.Quiet {
				fmt.Fprintln(cmd.ErrOrStderr(), output.Clean(w))
			}
			if !watch {
				return output.Emit(env.Format, dep, func() output.Table {
					return kvTable(dep, []string{"id", "status", "enclave_host", "hostname", "instance_size"})
				})
			}
			return watchDeployment(cmd, client, env, appID, output.Str(dep, "id"))
		},
	}
	cmd.Flags().StringVar(&versionID, "version", "", "version id (default: latest)")
	cmd.Flags().BoolVar(&confirmSurfaces, "confirm-surfaces", false, "confirm without prompting that the routes this version serves in the clear carry no personal data")
	cmd.Flags().StringVar(&location, "location", "", "deploy location code, e.g. europe-west9 (default: the only one available; see 'apps locations')")
	cmd.Flags().StringVar(&enclaveID, "enclave", "", "target enclave id (admin override; adopters use --location)")
	cmd.Flags().StringVar(&size, "size", "", "container VM size for THIS deployment: micro|small|medium|large|xlarge (default: the app's size; redeploying with a new size is the resize)")
	cmd.Flags().StringVar(&tenancy, "tenancy", "", "mutualised (default, shared CVM) or dedicated (a whole confidential VM, Medium/Large only)")
	cmd.Flags().StringVar(&instance, "instance", "", "deploy onto a dedicated instance you own (id or name; see 'privasys instances')")
	cmd.Flags().IntVar(&storageGB, "storage-gb", 0, "size the app's volume on FIRST deploy (default 1 GB; grow later with 'privasys volumes resize')")
	cmd.Flags().StringVar(&restore, "restore", "", "fill the app's volume from a backup first: a snapshot id from 'apps backup list', or latest (the volume must be absent on the target)")
	cmd.Flags().BoolVar(&watch, "watch", false, "poll until the deployment is active or failed")
	return cmd
}

// deployPhase maps a (status, container_state) pair to a friendly phase label
// and whether the deployment has finished (and failed). It collapses the raw
// status churn ("starting"/"pulling"/...) into a few human stages.
func deployPhase(status, container string) (label string, done, failed bool) {
	switch status {
	case "active", "deployed", "running":
		return "active", true, false
	case "failed", "error", "stopped":
		return status, true, true
	}
	switch container {
	case "pulling":
		return "pulling image", false, false
	case "running":
		return "starting container", false, false
	case "", "unknown":
		return "preparing", false, false
	default:
		return container, false, false
	}
}

// watchDeployment polls a deployment until it is active or fails. On a terminal
// it shows a single live spinner line that updates in place (one line, friendly
// phase); on a pipe/agent it prints one plain line per phase transition (no
// repetition). Used by `apps deploy --watch` and `apps update --watch`.
func watchDeployment(cmd *cobra.Command, client *api.Client, env *Env, appID, depID string) error {
	w := cmd.ErrOrStderr()
	tty := output.IsTTY(w)
	spin := []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
	start := time.Now()
	deadline := start.Add(5 * time.Minute)
	lastLabel := ""
	si := 0
	var cur map[string]interface{}
	var lastPoll time.Time
	var activeSince time.Time
	// After the deployment goes active, wait this long for a gateway to pull a
	// route set including the new hostname before declaring success — so the
	// endpoint is actually reachable (closes the deploy/attest propagation race).
	const routeWait = 25 * time.Second

	clear := func() {
		if tty {
			fmt.Fprint(w, "\r\033[K")
		}
	}

	for {
		if lastPoll.IsZero() || time.Since(lastPoll) >= 3*time.Second {
			deps, err := client.ListDeployments(cmd.Context(), appID)
			if err != nil {
				clear()
				return err
			}
			cur = nil
			for _, d := range deps {
				if output.Str(d, "id") == depID {
					cur = d
					break
				}
			}
			lastPoll = time.Now()
		}

		if cur != nil {
			label, done, failed := deployPhase(output.Str(cur, "status"), output.Str(cur, "container_state"))
			elapsed := int(time.Since(start).Seconds())

			if done && failed {
				clear()
				// A vault-backed app whose measurement just changed has its
				// data key locked pending owner approval (the upgrade gate).
				fmt.Fprintf(w, "deployment %s (%ds)\n", label, elapsed)
				fmt.Fprintf(w, "hint: if this app uses vault-backed storage and you changed the version or enclave, the data key may be locked pending approval — run: privasys apps upgrade %s\n", appID)
				return fmt.Errorf("deployment %s ended in status %q", depID, output.Str(cur, "status"))
			}
			if done { // active: gate success on the gateway route having propagated
				if activeSince.IsZero() {
					activeSince = time.Now()
				}
				routeReady, _ := cur["route_ready"].(bool)
				if routeReady {
					clear()
					output.Success(w, "active, routable (%ds)", elapsed)
					return output.Emit(env.Format, cur, func() output.Table {
						return kvTable(cur, []string{"id", "status", "container_state", "enclave_host", "hostname"})
					})
				}
				if time.Since(activeSince) > routeWait {
					clear()
					output.Success(w, "active (%ds)", elapsed)
					fmt.Fprintf(w, "warning: the app is active but route propagation to the gateway is unconfirmed; the endpoint may not be reachable yet — retry `attest` shortly\n")
					return output.Emit(env.Format, cur, func() output.Table {
						return kvTable(cur, []string{"id", "status", "container_state", "enclave_host", "hostname"})
					})
				}
				// Active but not yet routable — keep waiting (and rendering).
				label = "waiting for gateway route"
			}

			if tty {
				fmt.Fprintf(w, "\r\033[K%s %s (%ds)", string(spin[si%len(spin)]), label, elapsed)
				si++
			} else if label != lastLabel {
				fmt.Fprintf(w, "%s…\n", label)
				lastLabel = label
			}
		}

		if time.Now().After(deadline) {
			clear()
			return fmt.Errorf("timed out watching deployment %s", depID)
		}
		wait := 3 * time.Second
		if tty {
			wait = 120 * time.Millisecond // smooth spinner between polls
		}
		select {
		case <-cmd.Context().Done():
			clear()
			return cmd.Context().Err()
		case <-time.After(wait):
		}
	}
}

func newAppsStopCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "stop <app> <deployment-id>",
		Short: "Stop a running deployment",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			dep, err := client.StopDeployment(cmd.Context(), appID, args[1], force)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, dep, func() output.Table {
				return kvTable(dep, []string{"id", "status"})
			})
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "force stop")
	return cmd
}

func newAppsAPICmd() *cobra.Command {
	return &cobra.Command{
		Use:   "api <app>",
		Short: "List the app's exported functions (schema)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			schema, err := client.Schema(cmd.Context(), appID)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, schema, func() output.Table {
				rows := schemaRows(schema)
				return output.Table{Headers: []string{"INTERFACE", "FUNCTION", "ROLE", "PARAMS", "RESULTS"}, Rows: rows}
			})
		},
	}
}

func newAppsMcpCmd() *cobra.Command {
	var detectToken, username, password, imageHost, version string
	var removeNetwork bool
	cmd := &cobra.Command{
		Use:   "mcp <app>",
		Short: "Show the app's MCP tool manifest",
		Long: `Shows the app's MCP tool manifest (its privasys.json) as the platform knows it.

For a PRIVATE image the control plane cannot read the manifest label itself.
Pass --detect-with-token (or --username and --password) to read the
org.privasys.manifest label off a version's own pinned image with that pull
credential and record it on that version before showing it: the newest version,
or the one --version names. The platform refuses to stage, promote or deploy a
private image's version until its manifest is recorded. ` + "`privasys registry add`" + `
does this too, for the newest version; use this form after shipping a new
private image. The credential goes only to the registry you approve: you are
asked, or name it with --image-host. If the version drops a network block the
one before it declared, the platform refuses it unless you pass
--remove-network.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			if username != "" && password == "" {
				return fmt.Errorf("--username goes with --password")
			}
			if (version != "" || removeNetwork) && detectToken == "" && password == "" {
				return fmt.Errorf("--version and --remove-network go with --detect-with-token (or --username and --password)")
			}
			if detectToken != "" || password != "" {
				pass := password
				if pass == "" {
					pass = detectToken
				}
				rec := manifestRecord{version: version, removeNetwork: removeNetwork}
				recorded, err := recordManifestFromImage(cmd, env, client, appID, rec, username, pass, imageHost)
				if err != nil {
					return err
				}
				if !recorded && !env.Quiet {
					fmt.Fprintf(cmd.ErrOrStderr(), "note: nothing recorded: not a package app, or its image has no %s label\n", manifestLabel)
				}
			}
			m, err := client.MCP(ctx, appID)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, m, nil)
		},
	}
	f := cmd.Flags()
	f.StringVar(&detectToken, "detect-with-token", "", "read and record the manifest from the private image using this pull token / PAT")
	f.StringVar(&username, "username", "", "registry username (with --password), instead of --detect-with-token")
	f.StringVar(&password, "password", "", "registry password (with --username), instead of --detect-with-token")
	f.StringVar(&imageHost, "image-host", "", imageHostFlagDesc)
	f.StringVar(&version, "version", "", "the version whose manifest to record: its id, semver or number (default: the newest)")
	f.BoolVar(&removeNetwork, "remove-network", false, "agree that the version drops the network block the version before it declared")
	return cmd
}

func newAppsCallCmd() *cobra.Command {
	var data, host, token, path, method, attServer, appAuth string
	var headers []string
	var formFields, formFiles []string
	var noChallenge, doAttest, tokenStdin bool
	cmd := &cobra.Command{
		Use:         "call <app> <function>",
		Annotations: rawOutput,
		Short:       "Call an app function directly over RA-TLS (verifies the enclave first)",
		Long: `Calls an app function by connecting to its enclave over RA-TLS, verifying the
attestation, and sending the request directly — the control plane is never in
the data path. Your platform token is sent only where the enclave's runtime
verifies it itself (the configure endpoint, a route the app declares
authenticated, owner or role(...), or a priced route) and never reaches the
app's code; any other call carries no credential unless you name one with
--auth or --token. The response streams to stdout, so chunked and SSE endpoints work.

The enclave's quote is always verified with the attestation server (genuine TEE
and TCB) together with the fresh-nonce report-data binding, before anything is
sent.

  --data    JSON request body, or @file
  --host    enclave gateway FQDN (default: resolved from the app)
  --token   token to present to the app (default: none, or your access token
            where the runtime verifies it, see above)
  --token-stdin  read that token from stdin instead, so it is not on the
            command line, where other processes and shell history can see it:
            privasys auth print-access-token | privasys apps call ... --token-stdin
  --auth    the caller's own credential for an app that asks for one:
            "app" presents a token issued for this app itself (audience
            app:<app id>), "api-key" presents the key in
            PRIVASYS_APP_API_KEY. Neither is the platform token, and the
            platform token is then not sent at all.
  --path    container endpoint path (default: /<function>)
  --method  container HTTP method (default POST). A call to the app's
            configure endpoint without --data is refused unless --method is
            given: an empty POST there can reset the app's settings, so pass
            --method GET to read them.
  --field   a multipart/form-data field, name=value (repeatable)
  --file    a file sent as a multipart/form-data part, [field=]path
            (repeatable). With either, the body is multipart/form-data
            instead of JSON, for a container tool that takes files (an
            OpenAI-style /v1/audio/transcriptions, say). The file field
            defaults to the one the tool declares (a "format": "binary"
            property), else "file":
              privasys apps call cai transcribe --file audio.wav \
                --field model=whisper --field language=en
  --no-challenge  skip the fresh-nonce challenge (deterministic verify)`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if token, err = appTokenFlags(token, tokenStdin, data, os.Stdin, os.Stderr); err != nil {
				return err
			}
			ctx := cmd.Context()

			var body []byte
			if data != "" {
				var perr error
				if body, perr = parseJSONDataArg(data); perr != nil {
					return perr
				}
			}
			multipartBody := len(formFields)+len(formFiles) > 0
			if multipartBody && data != "" {
				return errors.New("--data and --field or --file both give the body; give one")
			}

			// Resolve app metadata (type/name/manifest) and the deployment
			// hostname. Metadata only — the data itself goes direct. --host
			// skips the hostname lookup.
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			appName, aType, serverName := args[0], "wasm", host
			app, err := client.GetApp(ctx, appID)
			if err != nil {
				return err
			}
			if n := output.Str(app, "name"); n != "" {
				appName = n
			}
			if t := appType(app); t != "" {
				aType = t
			}
			if path == "" && aType == "container" {
				path = resolveContainerPath(app, args[1])
			}
			multipartType := ""
			if multipartBody {
				if aType != "container" {
					return errors.New("--field and --file apply to container apps; a wasm app's function takes JSON")
				}
				fileFields, _ := ratls.MultipartTool(app, path)
				if body, multipartType, err = buildFormBody(formFields, formFiles, fileFields); err != nil {
					return err
				}
			}
			// The method, checked before anything is sent: an empty POST to
			// the app's configure endpoint is refused unless asked for.
			httpMethod := ""
			if aType == "container" {
				if httpMethod, err = ratls.CallMethod(method, body, path, ratls.ConfigureEndpoint(app)); err != nil {
					return fmt.Errorf("refusing the call: %w (--method, --data)", err)
				}
			} else if method != "" && !strings.EqualFold(strings.TrimSpace(method), "POST") {
				return errors.New("--method applies to container apps; a wasm app's function takes a call, not an HTTP method")
			}
			// The pin comes from the app's running deployment even when
			// --host names the address: whatever answers must be this app.
			depHost, pin, err := apptarget.Resolve(ctx, client, app, appID)
			if err != nil {
				return err
			}
			if serverName == "" {
				serverName = depHost
			}

			appTok := token
			if appAuth != "" {
				if token != "" {
					return errors.New("--auth and --token name two credentials; give one")
				}
				if appTok, err = auth.AppCredential(ctx, env.Cfg.Issuer, appID, appAuth); err != nil {
					return err
				}
			}
			// With no credential named, the platform token goes only to a route
			// the runtime verifies it on (configure, a guarded or priced
			// route); an app's own paths get none.
			callPath := path
			if callPath == "" {
				callPath = "/" + args[1]
			}
			if appTok == "" && aType == "container" && ratls.PlatformTokenGated(app, httpMethod, callPath) {
				appTok, err = auth.AccessToken(ctx, env.Cfg.Issuer)
				if err != nil {
					return err
				}
			}
			// The quote is always verified with the attestation server: the
			// request carries a token, and a local check alone proves neither
			// the quote's signature nor its TCB. Without a token nothing is sent.
			attURL := attServer
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			var nonce []byte
			if !noChallenge {
				nonce = ratls.NewNonce()
			}

			extra := map[string][]string{}
			for _, h := range headers {
				k, v, ok := strings.Cut(h, ":")
				k = strings.TrimSpace(k)
				if !ok || k == "" {
					return fmt.Errorf("--header %q: expected \"Name: value\"", h)
				}
				extra[k] = append(extra[k], strings.TrimSpace(v))
			}
			if multipartType != "" {
				for k := range extra {
					if strings.EqualFold(k, "Content-Type") {
						return errors.New("--header Content-Type and --field or --file both set the content type; drop the header")
					}
				}
				extra["Content-Type"] = []string{multipartType}
			}

			out, done := output.ForTerminal(os.Stdout)
			status, err := ratls.Call(ctx, ratls.CallParams{
				Host: serverName, ServerName: serverName, AppName: appName, AppType: aType,
				Function: args[1], Path: path, Method: httpMethod, Body: body, AppToken: appTok, Headers: extra,
				Challenge: nonce, AttServerURL: attURL, AttServerTok: attTok, Pin: pin,
				DevImages: config.IsTestEndpoint(env.Cfg.Endpoint),
				Warn:      func(s string) { fmt.Fprintf(os.Stderr, "warning: %s: %s\n", appName, s) },
			}, out)
			done()
			if err != nil {
				return err
			}
			fmt.Println()
			if status >= 400 {
				return fmt.Errorf("app returned status %d", status)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&data, "data", "", "JSON request body, or @file to read from a file")
	cmd.Flags().StringVar(&host, "host", "", "enclave gateway FQDN (default: resolved from the app)")
	cmd.Flags().StringVar(&token, "token", "", "token to present to the app (default: none, or your access token where the runtime verifies it)")
	cmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read the token to present from stdin, keeping it off the command line")
	cmd.Flags().StringVar(&appAuth, "auth", "", "present the caller's own credential: app (a token for this app) or api-key (from PRIVASYS_APP_API_KEY)")
	cmd.Flags().StringVar(&path, "path", "", "container endpoint path (default: /<function>)")
	cmd.Flags().StringVar(&method, "method", "", "container HTTP method: GET, HEAD, POST, PUT, PATCH or DELETE (default POST)")
	cmd.Flags().StringArrayVar(&headers, "header", nil, "extra request header \"Name: value\" for a container call (repeatable)")
	cmd.Flags().StringArrayVar(&formFields, "field", nil, "a multipart/form-data field name=value for a container call (repeatable; with --file, instead of --data)")
	cmd.Flags().StringArrayVar(&formFiles, "file", nil, "a file to send as a multipart/form-data part: [field=]path (repeatable; the field defaults to the one the tool declares, else \"file\")")
	// --attest is kept so existing scripts still run; the verification it
	// asked for is now always on.
	cmd.Flags().BoolVar(&doAttest, "attest", false, "no effect: the quote is always verified with the attestation server")
	_ = cmd.Flags().MarkHidden("attest")
	cmd.Flags().StringVar(&attServer, "att-server", defaultAttServer, "an attestation server that must also confirm the quote; Privasys's always does")
	cmd.Flags().BoolVar(&noChallenge, "no-challenge", false, "skip the fresh-nonce challenge (deterministic verify)")
	return cmd
}

// resolveContainerPath maps a function name to a container endpoint via the
// app's privasys.json tool manifest, falling back to /<function>.
func resolveContainerPath(app map[string]interface{}, function string) string {
	mcp, ok := app["container_mcp"].(map[string]interface{})
	if ok {
		if tools, ok := mcp["tools"].([]interface{}); ok {
			for _, t := range tools {
				tm, ok := t.(map[string]interface{})
				if ok && output.Str(tm, "name") == function {
					if ep := output.Str(tm, "endpoint"); ep != "" {
						return ep
					}
				}
			}
		}
		// The configure section is not a tool, yet `apps configure` calls it
		// by its name (configDescriptor). Its endpoint is the only correct
		// path: a named section such as {"name":"load_model","endpoint":
		// "/v1/models/load"} must not become POST /load_model.
		if cfg, ok := mcp["configure"].(map[string]interface{}); ok {
			if ep := output.Str(cfg, "endpoint"); ep != "" {
				if function == output.Str(cfg, "name") || function == output.Str(cfg, "function") || function == strings.TrimPrefix(ep, "/") {
					return ep
				}
			}
		}
	}
	return "/" + function
}

func newAppsBuildsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "builds <app>",
		Short: "List build jobs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			builds, err := client.ListBuilds(cmd.Context(), appID)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, builds, func() output.Table {
				rows := make([][]string, 0, len(builds))
				for _, b := range builds {
					source := "git:" + shortHash(output.Str(b, "github_commit"))
					if output.Str(b, "github_commit") == "" {
						source = "wasm:" + shortHash(output.Str(b, "wasm_hash"))
					}
					rows = append(rows, []string{output.Str(b, "status"), output.Ago(output.Str(b, "created_at")),
						strings.TrimRight(source, ":"), output.Str(b, "run_url"), output.Str(b, "id")})
				}
				return output.Table{Headers: []string{"STATUS", "CREATED", "SOURCE", "RUN", "ID"}, Rows: rows}
			})
		},
	}
}

// --- helpers ---

func putStr(m map[string]interface{}, key, val string) {
	if val != "" {
		m[key] = val
	}
}

func kvTable(m map[string]interface{}, keys []string) output.Table {
	rows := make([][]string, 0, len(keys))
	for _, k := range keys {
		if v := output.Str(m, k); v != "" {
			rows = append(rows, []string{k, v})
		}
	}
	return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: rows}
}

func ifPresent(prefix, v string) string {
	if v == "" {
		return ""
	}
	return prefix + v
}

// schemaRows flattens an app schema (top-level functions + interfaces) into
// table rows.
func schemaRows(schema map[string]interface{}) [][]string {
	var rows [][]string
	addFns := func(iface string, fns []interface{}) {
		for _, fn := range fns {
			fm, ok := fn.(map[string]interface{})
			if !ok {
				continue
			}
			role := output.Str(fm, "role")
			if role == "" {
				role = "inference"
			}
			rows = append(rows, []string{iface, output.Str(fm, "name"), role, countOf(fm, "params"), countOf(fm, "results")})
		}
	}
	if fns, ok := schema["functions"].([]interface{}); ok {
		addFns("", fns)
	}
	if ifaces, ok := schema["interfaces"].([]interface{}); ok {
		for _, i := range ifaces {
			im, ok := i.(map[string]interface{})
			if !ok {
				continue
			}
			if fns, ok := im["functions"].([]interface{}); ok {
				addFns(output.Str(im, "name"), fns)
			}
		}
	}
	return rows
}

func countOf(m map[string]interface{}, key string) string {
	if a, ok := m[key].([]interface{}); ok {
		return fmt.Sprintf("%d", len(a))
	}
	return "0"
}

// --- config + actions (role-tagged tools on the schema/RPC surface) ---

// newAppsConfigureCmd configures an app by calling its role:config tool through
// the control-plane relay. A successful call lifts the configure-then-freeze
// gate. With no --set/--data it describes the required config.
func newAppsConfigureCmd() *cobra.Command {
	var set []string
	var data string
	cmd := &cobra.Command{
		Use:   "configure <app>",
		Short: "Configure an app (applies its owner setup; lifts the freeze gate)",
		Long: `Submits owner configuration to the app's image-declared configure section
(or a legacy role:config tool) via the control plane. A successful call lifts the
configure-then-freeze gate. With no --set/--data, prints the config target and its
field count.

  --set key=value   config value (repeatable)
  --data            JSON config body, or @file (overrides --set)`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			schema, err := client.Schema(ctx, appID)
			if err != nil {
				return err
			}
			name, fn := configDescriptor(schema)
			if name == "" || fn == nil {
				return fmt.Errorf("app declares no configuration")
			}
			if len(set) == 0 && data == "" {
				return output.Emit(env.Format, fn, func() output.Table {
					return output.Table{Headers: []string{"CONFIG", "FIELDS"}, Rows: [][]string{{name, countConfigFields(fn)}}}
				})
			}
			body, err := buildToolBody(set, data)
			if err != nil {
				return err
			}
			res, err := callAppDirect(ctx, env, client, appID, name, body)
			if err != nil {
				return err
			}
			if e := rpcResultError(res); e != "" {
				return fmt.Errorf("configure failed: %s", e)
			}
			return emitDone(cmd, env, map[string]interface{}{"status": "configured", "id": appID}, "Configured: the app now serves requests")
		},
	}
	cmd.Flags().StringArrayVar(&set, "set", nil, "config value key=value (repeatable)")
	cmd.Flags().StringVar(&data, "data", "", "JSON config body (or @file); overrides --set")
	return cmd
}

// newAppsDependenciesCmd sets the app's attested cross-enclave dependency set:
// the identities it is pinned to and will only complete an RA-TLS handshake
// with. The runtime seals the set into the OID 65230.7.1 certificate extension
// and enforces it fail-closed; the app itself never writes it.
func newAppsDependenciesCmd() *cobra.Command {
	var data string
	var clear bool
	cmd := &cobra.Command{
		Use:   "dependencies <app>",
		Short: "Set the app's attested cross-enclave dependency set",
		Long: `Pins the app to a fixed set of dependency identities (measurements + required
OIDs per dependency app). On the next (re)deploy the runtime seals the set into
the app's RA-TLS certificate (OID 65230.7.1) and refuses to connect to any
dependency that does not match.

  --data     dependency-set JSON, or @file (an array of entries, or {"entries":[...]})
  --clear    remove all declared dependencies`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !clear && data == "" {
				return fmt.Errorf("provide --data <json|@file> or --clear")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			var deps json.RawMessage
			if !clear {
				b, err := parseJSONDataArg(data)
				if err != nil {
					return err
				}
				if !json.Valid(b) {
					return fmt.Errorf("--data is not valid JSON")
				}
				deps = json.RawMessage(b)
			}
			if _, err := client.SetDependencies(ctx, appID, deps); err != nil {
				return err
			}
			if clear {
				return emitDone(cmd, env, map[string]interface{}{"status": "cleared", "id": appID}, "Dependencies cleared")
			}
			return emitDone(cmd, env, map[string]interface{}{"status": "updated", "id": appID, "applies": "next handshake or deploy"},
				"Dependencies updated (sealed on the next handshake or deploy)")
		},
	}
	cmd.Flags().StringVar(&data, "data", "", "dependency-set JSON (or @file)")
	cmd.Flags().BoolVar(&clear, "clear", false, "remove all declared dependencies")
	return cmd
}

func newAppsAllowedCallersCmd() *cobra.Command {
	var data string
	var clear, anyAttested bool
	var platforms []string
	var attestationServer string
	cmd := &cobra.Command{
		Use:   "allowed-callers <app>",
		Short: "Set which attested apps are recognised as callers over ingress mutual RA-TLS",
		Long: `Sets the attested apps recognised as callers of this app over ingress mutual
RA-TLS. On the next (re)deploy the runtime installs it as the ingress verification
policy: a caller that presents a client certificate must match an entry, or it is
rejected, and a matched caller's verified identity is passed to the app as
X-Privasys-Peer-* headers. This is the callee-side mirror of "apps dependencies".

This is a recognition list, not an access list. Callers that present no client
certificate (browsers, wallet sign-ins, plain clients) are still accepted, as
anonymous requests with no X-Privasys-Peer-* headers. On routes meant only for
attested apps, the app must require X-Privasys-Peer-Verified: true.

Two shapes, which combine:

  pinned callers   --data lists entries {app_id, measurements, required_oids};
                   an entry may be just {"app_id":"<uuid>"} to pin the caller's
                   current published measurement automatically. Such a pin
                   breaks when the caller redeploys or its host rolls.
  any attested app --any-attested admits every caller whose evidence verifies
                   and whose certificate names an app, with no pin: the app
                   sees who called and decides what to do with an unknown
                   caller (an app that charges its callers refuses one it
                   cannot bill). It is honoured only with --platform: a quote
                   proves a genuine TEE, not whose, and the app id is asserted
                   by the caller's own runtime, so the machines callers may run
                   on are what make it trustworthy.

  --data          allowed-caller JSON, or @file (an array of entries, or
                  {"entries":[...],"platforms":[...]})
  --any-attested  add the "*" entry (any attested caller)
  --platform      platform identity callers may run on (hex, as
                  "privasys apps attest" reports it; repeatable). Enforced on every
                  caller's quote, pinned ones included.
  --attestation-server  an attestation server that also verifies callers;
                  Privasys's always does (https URL). Both must confirm each
                  caller's quote. It must answer the Privasys attestation
                  server API and be reachable on a public host name; it
                  receives no credential.
  --clear         remove the ingress restriction (server-auth only)`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !clear && data == "" && !anyAttested && len(platforms) == 0 && attestationServer == "" {
				return fmt.Errorf("provide --data <json|@file>, --any-attested with --platform, or --clear")
			}
			if clear && (data != "" || anyAttested || len(platforms) > 0 || attestationServer != "") {
				return fmt.Errorf("--clear removes the allowed callers; it cannot be combined with --data, --any-attested, --platform or --attestation-server")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			var callers json.RawMessage
			if !clear {
				doc, err := allowedCallersDocument(data, anyAttested, platforms, attestationServer)
				if err != nil {
					return err
				}
				callers = doc
			}
			if _, err := client.SetAllowedCallers(ctx, appID, callers); err != nil {
				return err
			}
			result := map[string]interface{}{"status": "updated", "id": appID, "any_attested": anyAttested, "applies": "next deploy"}
			switch {
			case clear:
				return emitDone(cmd, env, map[string]interface{}{"status": "cleared", "id": appID}, "Allowed callers cleared (ingress server-auth only)")
			case anyAttested:
				return emitDone(cmd, env, result, "Allowed callers updated: any attested app from the listed platforms (applied on the next deploy)")
			}
			return emitDone(cmd, env, result, "Allowed callers updated (applied on the next deploy)")
		},
	}
	cmd.Flags().StringVar(&data, "data", "", "allowed-caller JSON (or @file)")
	cmd.Flags().BoolVar(&anyAttested, "any-attested", false, "admit any attested app (needs --platform)")
	cmd.Flags().StringArrayVar(&platforms, "platform", nil, "platform identity callers may run on (hex; repeatable)")
	cmd.Flags().StringVar(&attestationServer, "attestation-server", "", "an attestation server that also verifies callers; Privasys's always does (https URL)")
	cmd.Flags().BoolVar(&clear, "clear", false, "remove the ingress restriction")
	return cmd
}

// allowedCallersDocument composes the {"entries":[...],"platforms":[...]}
// document from --data (an entry array or a document), --any-attested,
// --platform and --attestation-server, so the flags and a hand-written file
// mean the same thing.
func allowedCallersDocument(data string, anyAttested bool, platforms []string, attestationServer string) (json.RawMessage, error) {
	doc := struct {
		Entries           []json.RawMessage `json:"entries"`
		Platforms         []string          `json:"platforms,omitempty"`
		AttestationServer string            `json:"attestation_server,omitempty"`
	}{Entries: []json.RawMessage{}}
	if data != "" {
		b, err := parseJSONDataArg(data)
		if err != nil {
			return nil, err
		}
		if !json.Valid(b) {
			return nil, fmt.Errorf("--data is not valid JSON")
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(b, &entries); err == nil {
			doc.Entries = entries
		} else if err := json.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("--data: expected an entry array or {\"entries\":[...]}: %w", err)
		}
	}
	if anyAttested {
		doc.Entries = append(doc.Entries, json.RawMessage(`{"app_id":"*"}`))
	}
	doc.Platforms = append(doc.Platforms, platforms...)
	if attestationServer != "" {
		doc.AttestationServer = attestationServer
	}
	// The wildcard needs platforms, whether they came from --platform or
	// from the document; the server refuses it without them too, but say it
	// here in the words of the flags.
	if anyAttested && len(doc.Platforms) == 0 {
		return nil, fmt.Errorf("--any-attested needs at least one platform (--platform, or \"platforms\" in --data): the machines callers may run on")
	}
	return json.Marshal(doc)
}

// newAppsActionCmd runs an app action tool via the control-plane relay and, when
// the tool declares x-privasys.progress, polls the named status tool to a
// terminal state, printing progress.
func newAppsActionCmd() *cobra.Command {
	var arg []string
	var data string
	cmd := &cobra.Command{
		Use:   "action <app> <name>",
		Short: "Run an app action tool, polling progress to completion",
		Long: `Invokes a role:action tool by name via the control plane. If the tool declares
a progress channel (x-privasys.progress), polls the status tool until it reaches
a terminal state.

  --arg key=value   input value (repeatable)
  --data            JSON body, or @file (overrides --arg)`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			schema, err := client.Schema(ctx, appID)
			if err != nil {
				return err
			}
			fn := functionByName(schema, args[1])
			if fn == nil {
				return fmt.Errorf("no such function %q (see `privasys apps api`)", args[1])
			}
			body, err := buildToolBody(arg, data)
			if err != nil {
				return err
			}
			res, err := callAppDirect(ctx, env, client, appID, args[1], body)
			if err != nil {
				return err
			}
			if e := rpcResultError(res); e != "" {
				return fmt.Errorf("action failed: %s", e)
			}
			// Progress goes to stderr; stdout carries the outcome.
			out := cmd.ErrOrStderr()
			tty := output.IsTTY(out)
			prog := progressSpec(fn)
			if prog == nil {
				return emitDone(cmd, env, map[string]interface{}{"status": "done", "action": args[1], "result": unwrapRpcResult(res)}, "%s: done", args[1])
			}
			last := ""
			for i := 0; i < 600; i++ {
				time.Sleep(2 * time.Second)
				st, err := callAppDirect(ctx, env, client, appID, prog.tool, map[string]interface{}{})
				if err != nil {
					return err
				}
				stu := unwrapRpcResult(st)
				// The app's own words: one clean line.
				state := output.Cell(output.Str(stu, prog.stateField))
				msg := ""
				if prog.messageField != "" {
					msg = output.Cell(output.Str(stu, prog.messageField))
				}
				if line := strings.TrimSpace(state + "  " + msg); line != last && !env.Quiet {
					if tty {
						fmt.Fprintf(out, "\r\033[K%s", line)
					} else {
						fmt.Fprintln(out, line)
					}
					last = line
				}
				finished := contains(prog.success, state) || contains(prog.failure, state)
				if finished && tty && last != "" {
					fmt.Fprintln(out)
				}
				if contains(prog.success, state) {
					return emitDone(cmd, env, map[string]interface{}{"status": "done", "action": args[1], "state": state, "message": msg}, "%s: %s", args[1], state)
				}
				if contains(prog.failure, state) {
					return fmt.Errorf("action failed: %s", msg)
				}
			}
			return fmt.Errorf("action did not finish in time")
		},
	}
	cmd.Flags().StringArrayVar(&arg, "arg", nil, "input key=value (repeatable)")
	cmd.Flags().StringVar(&data, "data", "", "JSON body (or @file); overrides --arg")
	return cmd
}

// --- helpers for config/action ---

func schemaFunctions(schema map[string]interface{}) []map[string]interface{} {
	var out []map[string]interface{}
	if fns, ok := schema["functions"].([]interface{}); ok {
		for _, f := range fns {
			if fm, ok := f.(map[string]interface{}); ok {
				out = append(out, fm)
			}
		}
	}
	return out
}

func functionByRole(schema map[string]interface{}, role string) map[string]interface{} {
	for _, fm := range schemaFunctions(schema) {
		if output.Str(fm, "role") == role {
			return fm
		}
	}
	return nil
}

// configDescriptor resolves the app's owner-configuration target: the dedicated
// top-level `configure` section, or a role:config tool. A section that names no
// target (only a readiness_path, say) leaves the tool as the target. Returns the
// RPC name and a descriptor map (for display), or ("", nil) when none is declared.
func configDescriptor(schema map[string]interface{}) (string, map[string]interface{}) {
	if cfg, ok := schema["configure"].(map[string]interface{}); ok {
		name := output.Str(cfg, "name")
		if name == "" {
			if f := output.Str(cfg, "function"); f != "" {
				name = f
			} else if ep := output.Str(cfg, "endpoint"); ep != "" {
				name = strings.TrimPrefix(ep, "/")
			}
		}
		if name != "" {
			return name, cfg
		}
	}
	if fn := functionByRole(schema, "config"); fn != nil {
		return output.Str(fn, "name"), fn
	}
	return "", nil
}

// countConfigFields returns the field count for a config descriptor: the
// `inputSchema.properties` length for a `configure` section, else the legacy
// tool's `params` count.
func countConfigFields(fn map[string]interface{}) string {
	if is, ok := fn["inputSchema"].(map[string]interface{}); ok {
		if props, ok := is["properties"].(map[string]interface{}); ok {
			return fmt.Sprintf("%d", len(props))
		}
	}
	return countOf(fn, "params")
}

func functionByName(schema map[string]interface{}, name string) map[string]interface{} {
	for _, fm := range schemaFunctions(schema) {
		if output.Str(fm, "name") == name {
			return fm
		}
	}
	return nil
}

// buildToolBody turns --set/--arg key=value pairs (or a --data JSON blob) into a
// request body.
func buildToolBody(kv []string, data string) (interface{}, error) {
	if data != "" {
		b, err := parseJSONDataArg(data)
		if err != nil {
			return nil, err
		}
		var v interface{}
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, fmt.Errorf("--data is not valid JSON: %w", err)
		}
		return v, nil
	}
	m := map[string]interface{}{}
	for _, p := range kv {
		i := strings.IndexByte(p, '=')
		if i < 0 {
			return nil, fmt.Errorf("invalid key=value %q", p)
		}
		m[p[:i]] = p[i+1:]
	}
	return m, nil
}

// rpcResultError returns a non-empty error string if the RPC envelope carries a
// transport error or a WIT-level Err (returns[0].value.err); otherwise "".
func rpcResultError(res map[string]interface{}) string {
	if e, ok := res["error"].(string); ok && e != "" {
		return e
	}
	if rs, ok := res["returns"].([]interface{}); ok && len(rs) > 0 {
		if r0, ok := rs[0].(map[string]interface{}); ok {
			if val, ok := r0["value"].(map[string]interface{}); ok {
				if e, ok := val["err"]; ok && e != nil {
					return fmt.Sprintf("%v", e)
				}
			}
		}
	}
	return ""
}

// unwrapRpcResult returns the inner record of an RPC response: container apps
// return their JSON directly; wasm apps wrap it as returns[0].value(.ok).
func unwrapRpcResult(res map[string]interface{}) map[string]interface{} {
	if rs, ok := res["returns"].([]interface{}); ok && len(rs) > 0 {
		if r0, ok := rs[0].(map[string]interface{}); ok {
			if val, ok := r0["value"].(map[string]interface{}); ok {
				if okv, ok := val["ok"].(map[string]interface{}); ok {
					return okv
				}
				return val
			}
		}
	}
	return res
}

type progSpec struct {
	tool, stateField, progressField, messageField string
	success, failure                              []string
}

func progressSpec(fn map[string]interface{}) *progSpec {
	xp, ok := fn["x_privasys"].(map[string]interface{})
	if !ok {
		return nil
	}
	p, ok := xp["progress"].(map[string]interface{})
	if !ok {
		return nil
	}
	ps := &progSpec{
		tool:          output.Str(p, "tool"),
		stateField:    output.Str(p, "stateField"),
		progressField: output.Str(p, "progressField"),
		messageField:  output.Str(p, "messageField"),
	}
	if ps.tool == "" || ps.stateField == "" {
		return nil
	}
	if t, ok := p["terminal"].(map[string]interface{}); ok {
		ps.success = anyToStrSlice(t["success"])
		ps.failure = anyToStrSlice(t["failure"])
	}
	return ps
}

func anyToStrSlice(v interface{}) []string {
	a, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(a))
	for _, x := range a {
		out = append(out, fmt.Sprintf("%v", x))
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
