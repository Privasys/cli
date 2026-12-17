// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
)

// The app views for people: is it up, where, and what runs. Structured output
// stays the platform's own records.

// currentDeployment is the running deployment, else nil. An app should have at
// most one; with several, the newest is shown.
func currentDeployment(deps []map[string]interface{}) map[string]interface{} {
	for _, d := range newestFirst(deps) {
		if isActive(d) {
			return d
		}
	}
	return nil
}

func isActive(d map[string]interface{}) bool {
	switch output.Str(d, "status") {
	case "active", "deployed", "running":
		return true
	}
	return false
}

func newestFirst(deps []map[string]interface{}) []map[string]interface{} {
	out := append([]map[string]interface{}(nil), deps...)
	// RFC 3339 times in UTC sort as text.
	sort.SliceStable(out, func(i, j int) bool {
		return output.Str(out[i], "created_at") > output.Str(out[j], "created_at")
	})
	return out
}

// deploymentState is one word or two on a deployment. container_state is what
// was last seen of the container, so it only means something while the
// deployment is active: a stopped one keeps "running" for ever.
func deploymentState(d map[string]interface{}) string {
	if !isActive(d) {
		return output.Str(d, "status")
	}
	switch cs := output.Str(d, "container_state"); cs {
	case "", "running", "unknown":
		return "running"
	case "awaiting_config":
		return "awaiting configuration"
	default:
		return strings.ReplaceAll(cs, "_", " ")
	}
}

// appState is the state of the app: its running deployment's, else what keeps
// it from running.
func appState(app map[string]interface{}, deps []map[string]interface{}) string {
	if d := currentDeployment(deps); d != nil {
		return deploymentState(d)
	}
	if len(deps) > 0 {
		return deploymentState(newestFirst(deps)[0])
	}
	if s := output.Str(app, "status"); s != "" && s != "built" {
		return s
	}
	return "not deployed"
}

func appURL(d map[string]interface{}) string {
	if h := output.Str(d, "hostname"); h != "" {
		return "https://" + h
	}
	return ""
}

// deploymentsOf reads every app's deployments, a few at a time. An app whose
// deployments cannot be read is left out of the result.
func deploymentsOf(ctx context.Context, client *api.Client, apps []map[string]interface{}) map[string][]map[string]interface{} {
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := map[string][]map[string]interface{}{}
	slots := make(chan struct{}, 8)
	for _, a := range apps {
		id := output.Str(a, "id")
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			deps, err := client.ListDeployments(ctx, id)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if deps == nil {
				deps = []map[string]interface{}{}
			}
			out[id] = deps
		}()
	}
	wg.Wait()
	return out
}

func newAppsListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List your apps and whether each one is running",
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			apps, err := client.ListApps(cmd.Context())
			if err != nil {
				return err
			}
			if len(apps) == 0 && !structured(env.Format) {
				fmt.Fprintln(cmd.ErrOrStderr(), "You have no apps yet. Create one with `privasys apps create`.")
				return nil
			}
			return output.Emit(env.Format, apps, func() output.Table {
				deps := deploymentsOf(cmd.Context(), client, apps)
				rows := make([][]string, 0, len(apps))
				for _, a := range apps {
					id := output.Str(a, "id")
					state, url := "unknown", ""
					if ds, ok := deps[id]; ok {
						state = appState(a, ds)
						url = appURL(currentDeployment(ds))
					}
					rows = append(rows, []string{output.Str(a, "name"), state, appType(a), url, id})
				}
				return output.Table{Headers: []string{"NAME", "STATE", "TYPE", "URL", "ID"}, Rows: rows}
			})
		},
	}
}

func newAppsDescribeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "describe <app>",
		Short: "Show an app: its state, address, version, location and settings",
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
			app, err := client.GetApp(cmd.Context(), appID)
			if err != nil {
				return err
			}
			if structured(env.Format) {
				return output.Emit(env.Format, app, nil)
			}
			deps, err := client.ListDeployments(cmd.Context(), appID)
			if err != nil {
				return err
			}
			cur := currentDeployment(deps)
			labels := deploymentLabels(cmd.Context(), client, appID)
			if err := output.Emit(env.Format, nil, func() output.Table { return describeTable(app, deps, cur, labels) }); err != nil {
				return err
			}
			if cur != nil && output.Str(cur, "container_state") == "awaiting_config" && !env.Quiet {
				fmt.Fprintf(cmd.ErrOrStderr(), "\nThe app serves nothing until you configure it: privasys apps configure %s\n", output.Cell(output.Str(app, "name")))
			}
			return nil
		},
	}
}

func describeTable(app map[string]interface{}, deps []map[string]interface{}, cur map[string]interface{}, l labels) output.Table {
	var rows [][]string
	add := func(label, value string) {
		if value != "" {
			rows = append(rows, []string{label, value})
		}
	}
	name := output.Str(app, "name")
	add("name", name)
	if title := output.Str(app, "display_name"); title != name {
		add("title", title)
	}
	add("state", appState(app, deps))
	if cur != nil {
		add("url", appURL(cur))
		add("version", l.version(cur))
		add("location", l.location(cur))
		add("deployed", output.When(output.Str(cur, "deployed_at")))
	}
	add("type", appType(app))
	add("size", output.Str(app, "instance_size"))
	source := output.Str(app, "github_repo")
	if b := output.Str(app, "github_branch"); source != "" && b != "" {
		source += " (" + b + ")"
	}
	if source == "" {
		// The repository only: the app record keeps the digest it was created
		// with, not the one that runs (that is the version).
		source, _, _ = strings.Cut(output.Str(app, "container_image"), "@")
	}
	add("source", source)
	if b, ok := app["container_storage"].(bool); ok {
		add("encrypted storage", output.YesNo(b))
	}
	add("visibility", output.Str(app, "visibility"))
	owner := output.Str(app, "owner_name")
	if e := output.Str(app, "owner_email"); e != "" {
		owner = strings.TrimSpace(owner + " <" + e + ">")
	}
	if owner == "" {
		owner = output.Str(app, "owner_sub")
	}
	add("owner", owner)
	add("created", output.When(output.Str(app, "created_at")))
	add("id", output.Str(app, "id"))
	// What the app serves in the clear through the platform gateway (its
	// manifest surfaces); absent when everything is sealed.
	add("served in the clear", surfacesSummary(app))
	return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: rows}
}

// labels turn the ids of a deployment into names. They are read best-effort:
// what cannot be read stays empty, the deployment is still shown.
type labels struct {
	versions  map[string]string
	locations map[string]string
}

func deploymentLabels(ctx context.Context, client *api.Client, appID string) labels {
	l := labels{versions: map[string]string{}, locations: map[string]string{}}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		vs, _ := client.ListVersions(ctx, appID)
		for _, v := range vs {
			l.versions[output.Str(v, "id")] = versionName(v)
		}
	}()
	go func() {
		defer wg.Done()
		encs, _ := client.CompatibleEnclaves(ctx, appID)
		for _, e := range encs {
			l.locations[output.Str(e, "id")] = api.EnclaveLocationCode(e)
		}
	}()
	wg.Wait()
	return l
}

func (l labels) version(d map[string]interface{}) string {
	return l.versions[output.Str(d, "version_id")]
}
func (l labels) location(d map[string]interface{}) string {
	return l.locations[output.Str(d, "enclave_id")]
}

// versionName is the version's semver, else its number.
func versionName(v map[string]interface{}) string {
	if s := output.Str(v, "semver"); s != "" {
		return s
	}
	if n := output.Str(v, "version_number"); n != "" {
		return "v" + n
	}
	return ""
}

func versionSource(v map[string]interface{}) string {
	src, hash := versionSrcHash(v)
	if src == "" || hash == "" {
		return src + hash
	}
	return src + ":" + hash
}

func newAppsVersionsListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list <app>",
		Short: "List versions, newest first",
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
			vs, err := client.ListVersions(cmd.Context(), appID)
			if err != nil {
				return err
			}
			var manifests map[string]map[string]interface{}
			var notes []string
			if err := output.Emit(env.Format, vs, func() output.Table {
				running := ""
				if deps, err := client.ListDeployments(cmd.Context(), appID); err == nil {
					running = output.Str(currentDeployment(deps), "version_id")
				}
				manifests = versionManifests(cmd.Context(), client, appID, vs)
				rows := make([][]string, 0, len(vs))
				for _, v := range vs {
					id, status := output.Str(v, "id"), output.Str(v, "status")
					if id != "" && id == running {
						status = "running"
					}
					row := []string{versionName(v), status, output.Ago(output.Str(v, "created_at")), versionSource(v)}
					if len(manifests) > 0 {
						row = append(row, manifestState(manifests[id]))
						if n := manifestNote(manifests[id], args[0], versionName(v)); n != "" {
							notes = append(notes, versionName(v)+": manifest "+n)
						}
					}
					rows = append(rows, append(row, id))
				}
				if len(manifests) > 0 {
					return output.Table{Headers: []string{"VERSION", "STATUS", "CREATED", "SOURCE", "MANIFEST", "ID"}, Rows: rows}
				}
				return output.Table{Headers: []string{"VERSION", "STATUS", "CREATED", "SOURCE", "ID"}, Rows: rows}
			}); err != nil {
				return err
			}
			for _, n := range notes {
				fmt.Fprintln(cmd.ErrOrStderr(), n)
			}
			return nil
		},
	}
}

// recentDeployments is how many past deployments the table shows by default.
const recentDeployments = 5

func newAppsDeploymentsCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "deployments <app>",
		Short: "List an app's running deployment and the latest past ones",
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
			deps, err := client.ListDeployments(cmd.Context(), appID)
			if err != nil {
				return err
			}
			if structured(env.Format) {
				return output.Emit(env.Format, deps, nil)
			}
			shown, older := deploymentsToShow(deps, all)
			l := deploymentLabels(cmd.Context(), client, appID)
			if err := output.Emit(env.Format, nil, func() output.Table {
				rows := make([][]string, 0, len(shown))
				for _, d := range shown {
					rows = append(rows, []string{deploymentState(d), l.version(d), l.location(d),
						output.Ago(output.Str(d, "created_at")), output.Ago(output.Str(d, "stopped_at")), output.Str(d, "id")})
				}
				return output.Table{Headers: []string{"STATE", "VERSION", "LOCATION", "CREATED", "STOPPED", "ID"}, Rows: rows}
			}); err != nil {
				return err
			}
			if older > 0 && !env.Quiet {
				fmt.Fprintf(cmd.ErrOrStderr(), "%d older not shown; --all lists them.\n", older)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "list every deployment (--format json always does)")
	return cmd
}

// deploymentsToShow is every deployment that has not ended, then the latest
// ones that have, and how many are left out.
func deploymentsToShow(deps []map[string]interface{}, all bool) ([]map[string]interface{}, int) {
	var live, past []map[string]interface{}
	for _, d := range newestFirst(deps) {
		switch output.Str(d, "status") {
		case "stopped", "failed", "error", "deleted":
			past = append(past, d)
		default:
			live = append(live, d)
		}
	}
	older := 0
	if !all && len(past) > recentDeployments {
		older = len(past) - recentDeployments
		past = past[:recentDeployments]
	}
	return append(live, past...), older
}
