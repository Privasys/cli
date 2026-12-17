// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/oci"
	"github.com/Privasys/cli/internal/output"
)

// manifestLabel is the OCI label that carries an app's privasys.json.
const manifestLabel = "org.privasys.manifest"

// imageHostFlagDesc describes --image-host, shared by the commands that read a
// private image with the owner's credential.
const imageHostFlagDesc = "the registry host you expect the app's image on, e.g. ghcr.io: the credential goes nowhere else, and you are not asked"

// approveImageHost gets the owner's agreement before their pull credential goes
// to the app's registry. The image reference comes from the control plane,
// which never holds the credential and must not be able to obtain it by naming
// another host, so the owner states the host (--image-host) or approves it here.
func approveImageHost(cmd *cobra.Command, env *Env, image, imageHost string) error {
	ref, err := oci.ParseRef(image)
	if err != nil {
		return err
	}
	if imageHost != "" {
		want, err := oci.ParseRef(imageHost + "/app")
		if err != nil {
			return fmt.Errorf("--image-host: %w", err)
		}
		if !strings.EqualFold(want.Registry, ref.Registry) {
			return fmt.Errorf("the platform names the app's image %s, on %s and not %s: the credential was not sent", image, ref.Registry, imageHost)
		}
		return nil
	}
	if env.NoInput || !stdoutIsTTY() {
		return fmt.Errorf("the platform names the app's image %s: pass --image-host %s to send the credential to that registry", image, ref.Registry)
	}
	ok, err := confirm(cmd, env, fmt.Sprintf("Send your pull credential to %s to read the manifest of %s?", ref.Registry, image))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the credential was not sent to %s", ref.Registry)
	}
	return nil
}

// manifestRecord says which version's manifest to record, and whether the
// owner asked to drop a network block the version before it declared.
type manifestRecord struct {
	version       string // its id, semver or number; "" is the newest
	removeNetwork bool
}

// pickVersion finds the version ref names, by id, semver or number, or the
// newest when ref is empty. A semver or number that names several is refused.
func pickVersion(vs []map[string]interface{}, ref string) (map[string]interface{}, error) {
	if len(vs) == 0 {
		return nil, errors.New("the app has no versions")
	}
	if ref == "" {
		id := api.NewestVersionID(vs)
		if id == "" {
			return nil, errors.New("the app's versions carry no version number: name the version with --version")
		}
		ref = id
	}
	var found []map[string]interface{}
	for _, v := range vs {
		if output.Str(v, "id") == ref {
			return v, nil
		}
		if output.Str(v, "semver") == ref || output.Str(v, "version_number") == ref {
			found = append(found, v)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("version %q not found", ref)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("%d versions are %q: name one by its id", len(found), ref)
}

// versionPinnedImage is the image a container version runs: the repository its
// container_image names, at the digest its measurement set records (or the
// digest its container_image is pinned to). Never the app's container_image,
// which keeps the image the app was created with.
func versionPinnedImage(v map[string]interface{}) (image, digest string, err error) {
	named := output.Str(v, "container_image")
	if named == "" {
		return "", "", errors.New("the version names no container image")
	}
	ref, err := oci.ParseRef(named)
	if err != nil {
		return "", "", fmt.Errorf("the version's image %s: %w", named, err)
	}
	if ms, ok := v["measurement_set"].(map[string]interface{}); ok {
		digest = output.Str(ms, "image_digest")
	}
	switch {
	case digest == "":
		digest = ref.Digest
	case ref.Digest != "" && ref.Digest != digest:
		return "", "", fmt.Errorf("the version names the image %s but measured %s", named, digest)
	}
	if digest == "" {
		return "", "", fmt.Errorf("the version's image %s is not pinned to a digest", named)
	}
	image = ref.Registry + "/" + ref.Repo + "@" + digest
	if _, err := oci.ParseRef(image); err != nil {
		return "", "", fmt.Errorf("the version's image: %w", err)
	}
	return image, digest, nil
}

// recordManifestFromImage reads the manifest label off a version's own pinned
// private image with the given pull credential and records it on that version
// through the owner API. The control plane reads image labels anonymously by
// design and so never sees the manifest of a private image, and it refuses to
// stage, promote or deploy a version whose manifest was not read. What is
// recorded is bound to the version: the label is read at the version's digest
// (the registry's content is checked against it), and that digest goes with
// it as source_ref, which the control plane checks is the version's own.
//
// It returns (false, nil) when the app is not a package app or the image
// carries no manifest label.
func recordManifestFromImage(cmd *cobra.Command, env *Env, client *api.Client, appID string, rec manifestRecord, username, password, imageHost string) (bool, error) {
	return recordManifestFromImageWith(cmd, env, client, appID, rec, username, password, imageHost, oci.NewClient())
}

// recordManifestFromImageWith is recordManifestFromImage reading the image
// with reg.
func recordManifestFromImageWith(cmd *cobra.Command, env *Env, client *api.Client, appID string, rec manifestRecord, username, password, imageHost string, reg *oci.Client) (bool, error) {
	ctx := cmd.Context()
	app, err := client.GetApp(ctx, appID)
	if err != nil {
		return false, err
	}
	if source, _ := app["source_type"].(string); source != "" && source != "package" {
		return false, nil
	}
	vs, err := client.ListVersions(ctx, appID)
	if err != nil {
		return false, fmt.Errorf("the app's versions: %w", err)
	}
	v, err := pickVersion(vs, rec.version)
	if err != nil {
		return false, err
	}
	vid, label := output.Str(v, "id"), output.Str(v, "semver")
	if label == "" {
		label = vid
	}
	image, digest, err := versionPinnedImage(v)
	if err != nil {
		return false, fmt.Errorf("version %s: %w", label, err)
	}
	if err := approveImageHost(cmd, env, image, imageHost); err != nil {
		return false, err
	}
	raw, err := reg.FetchLabel(ctx, image, manifestLabel, &oci.Credential{Username: username, Password: password})
	if err != nil {
		return false, fmt.Errorf("read %s from %s: %w", manifestLabel, image, err)
	}
	if len(raw) == 0 {
		return false, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return false, fmt.Errorf("the %s label of %s is not a JSON object", manifestLabel, image)
	}
	body := map[string]any{"manifest": raw, "source": "cli", "source_ref": digest}
	if rec.removeNetwork {
		body["remove_network"] = true
	}
	out, err := client.RecordVersionManifest(ctx, appID, vid, body)
	if err != nil {
		var se *api.StatusError
		if errors.As(err, &se) && se.Status == http.StatusNotFound {
			return false, fmt.Errorf("record the manifest of version %s: the platform does not record a version's manifest yet: %w", label, err)
		}
		return false, fmt.Errorf("record the manifest of version %s: %w", label, err)
	}
	if !env.Quiet {
		var m struct {
			Tools []json.RawMessage `json:"tools"`
		}
		_ = json.Unmarshal(raw, &m)
		src := output.Str(out, "manifest_source")
		if src == "" {
			src = output.Str(out, "source")
		}
		output.Success(cmd.ErrOrStderr(), "Recorded the manifest of version %s from %s (%d tools): source %s, %s, recorded by %s",
			label, image, len(m.Tools), src, output.Str(out, "source_ref"), output.Str(out, "recorded_by"))
	}
	return true, nil
}

// manifestState is a version's manifest record in a word or two, for a table.
func manifestState(m map[string]interface{}) string {
	state := map[string]string{"read": "read", "cli": "from the CLI", "hand": "by hand", "legacy": "legacy", "none": "none", "unread": "not read"}[output.Str(m, "source")]
	if b, _ := m["network_dropped"].(bool); b {
		state += ", network dropped"
	}
	return strings.TrimPrefix(state, ", ")
}

// manifestNote tells the owner what a version's manifest record asks of them,
// or "" when it asks nothing: the platform refuses to stage, promote or deploy
// a version whose manifest was not read, and a dropped network block needs
// their word.
func manifestNote(m map[string]interface{}, app, version string) string {
	var notes []string
	switch output.Str(m, "source") {
	case "unread":
		notes = append(notes, fmt.Sprintf("not read: record it with `privasys apps mcp %s --detect-with-token … --version %s`", app, version))
	case "hand":
		notes = append(notes, "recorded by hand, not read off the image")
	}
	if b, _ := m["network_dropped"].(bool); b {
		notes = append(notes, fmt.Sprintf("its network block was dropped: confirm with `privasys apps mcp %s --detect-with-token … --version %s --remove-network`, or record one that keeps it", app, version))
	}
	return strings.Join(notes, "; ")
}

// versionManifests reads the manifest record of each container version, for
// the owner's view. A platform without the route answers 404 for the first,
// and then none is asked for.
func versionManifests(ctx context.Context, client *api.Client, appID string, vs []map[string]interface{}) map[string]map[string]interface{} {
	out := map[string]map[string]interface{}{}
	for _, v := range vs {
		id := output.Str(v, "id")
		if id == "" || output.Str(v, "app_type") != "container" {
			continue
		}
		m, err := client.VersionManifest(ctx, appID, id)
		if err != nil {
			var se *api.StatusError
			if errors.As(err, &se) && se.Status == http.StatusNotFound && len(out) == 0 {
				return out
			}
			continue
		}
		out[id] = m
	}
	return out
}
