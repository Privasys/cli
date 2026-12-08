// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// vaultQuorum is how many vaults must accept an operation.
const vaultQuorum = 2

func newEnclavesPromoteReleaseCmd() *cobra.Command {
	var release string
	var exclude []string
	var dryRun, oneByOne bool
	var parallel int
	cmd := &cobra.Command{
		Use:   "promote-release <enclave> --release <tag>",
		Short: "Approve every key on a host for a runtime release, with one approval",
		Long: `Before a host rolls to a new runtime release, every key on it must admit the
release's measurements. This stages each one for the release and promotes them
all: the manager /data key, the key of every app on the enclave, and their
registry credentials. The keys whose policy asks for a step-up on promote are
approved together under ONE wallet approval; a key whose policy asks for none
is promoted on your own sign-in, with no approval, after the others are
approved.

The approval lasts 5 minutes from the moment it starts, so the promotes run in
parallel once you approve. The command exits non-zero unless every key was
promoted: do not swap the boot disk otherwise. After a partial failure it offers
to try again for the keys left.

  --release     the release tag (or its https URL) the host is rolling to
  --dry-run     list the operations a real run would carry out, changing
                nothing: no key is staged. Digests and policy versions appear
                only at the real run
  --one-by-one  one approval per key, as before. Used automatically when the
                identity provider does not offer batches yet
  --exclude     leave an app out, by name or id (repeatable). Its key will not
                admit the release, so that app will not start after the roll
  --parallel    how many stages or promotes run at once (default 4)

Name the platform with --prod or --test: a roll is for one of them.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(release) == "" {
				return fmt.Errorf("--release <tag> is required")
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
			out := cmd.ErrOrStderr()
			enclave, err := resolveEnclave(ctx, client, args[0])
			if err != nil {
				return err
			}
			enclaveID, name := output.Str(enclave, "id"), output.Str(enclave, "name")
			if tee := output.Str(enclave, "tee_type"); tee != "" && !strings.EqualFold(tee, "tdx") {
				return fmt.Errorf("%s is a %s enclave: runtime releases apply to TDX hosts", name, tee)
			}
			fmt.Fprintf(out, "Platform: %s\nEnclave:  %s (%s)\nRelease:  %s\n", env.Cfg.Endpoint, name, enclaveID, release)
			sources := func(d *api.VaultDirectory) *secrets.SourceGroup { return sourceGroup(out, env, client, d) }
			targets, err := releaseTargets(ctx, client, env.Cfg.Issuer, enclaveID, name, release, exclude, out, sources)
			if err != nil {
				return err
			}
			run := &approvalRun{
				Label:    releaseLabel(release, name),
				Issuer:   env.Cfg.Issuer,
				Targets:  targets,
				Parallel: parallel,
				DryRun:   dryRun,
				OneByOne: oneByOne,
				Bearer:   func(ctx context.Context) (string, error) { return auth.AccessToken(ctx, env.Cfg.Issuer) },
				Refresh: func(ctx context.Context) error {
					tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
					if err == nil {
						client.Token = tok
					}
					return err
				},
				Ask:  func(prompt string) (bool, error) { return confirm(cmd, env, prompt) },
				Open: secrets.OpenBrowser,
				Out:  out,
			}
			if err := run.Run(ctx); err != nil {
				return err
			}
			result := map[string]interface{}{"status": "promoted", "enclave_id": enclaveID, "enclave": name, "release": release, "keys": len(targets)}
			if dryRun {
				result["status"] = "dry_run"
				return emitDone(cmd, env, result, "Dry run: nothing was staged or approved")
			}
			return emitDone(cmd, env, result, "Every key on %s admits %s", name, release)
		},
	}
	f := cmd.Flags()
	f.StringVar(&release, "release", "", "the release tag (or its https URL) the host is rolling to")
	f.BoolVar(&dryRun, "dry-run", false, "list the operations a real run would carry out, staging nothing")
	f.BoolVar(&oneByOne, "one-by-one", false, "one approval per key")
	f.StringArrayVar(&exclude, "exclude", nil, "leave this app out, by name or id (repeatable)")
	f.IntVar(&parallel, "parallel", 4, "how many stages or promotes run at once")
	return cmd
}

// resolveEnclave finds an enclave by id or by name.
func resolveEnclave(ctx context.Context, client *api.Client, ref string) (map[string]interface{}, error) {
	if isUUID(ref) {
		return client.GetEnclave(ctx, ref)
	}
	enclaves, err := client.ListEnclaves(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range enclaves {
		if output.Str(e, "name") == ref {
			return e, nil
		}
	}
	return nil, notFoundf("no enclave named %q on this platform", ref)
}

// releaseLabel is the description on the approval card, at most 120 characters.
func releaseLabel(release, enclave string) string {
	label := "Runtime " + path.Base(release) + " on " + enclave
	if r := []rune(label); len(r) > 120 {
		label = string(r[:120])
	}
	return strings.TrimSpace(label)
}

// releaseTargets lists what a roll of this enclave must promote: its manager
// key first, then each app with a vault-backed key.
//
// sources, when set, makes the manager key's group a source group, where the
// key owner's destroyed marks may count; nil reads it with VaultDirectoryAt.
func releaseTargets(ctx context.Context, client *api.Client, issuer, enclaveID, enclaveName, release string, exclude []string, out io.Writer, sources func(*api.VaultDirectory) *secrets.SourceGroup) ([]approvalTarget, error) {
	placed, err := client.ListEnclaveApps(ctx, enclaveID)
	if err != nil {
		return nil, err
	}
	targets := []approvalTarget{{
		Name: "manager /data key",
		Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			return prepareManagerKey(ctx, client, issuer, enclaveID, enclaveName, release, sources)
		},
		Preview: func(ctx context.Context) ([]approvalPreview, error) {
			return previewManagerKey(ctx, client, enclaveID, enclaveName)
		},
	}}
	excluded := map[string]bool{}
	for _, ref := range exclude {
		excluded[ref] = false
	}
	seen := map[string]bool{}
	for _, d := range placed {
		appID, name := output.Str(d, "app_id"), output.Str(d, "name")
		if seen[appID] {
			continue // the newest deployment of each app comes first
		}
		seen[appID] = true
		_, byName := excluded[name]
		_, byID := excluded[appID]
		if byName || byID {
			if byName {
				excluded[name] = true
			}
			if byID {
				excluded[appID] = true
			}
			fmt.Fprintf(out, "Left out: %s (--exclude). Its key will not admit the release.\n", name)
			continue
		}
		if t := output.Str(d, "app_type"); t != "" && t != "container" {
			continue // a WASM app's measurement does not follow the TDX runtime
		}
		deploymentID := output.Str(d, "deployment_id")
		targets = append(targets, approvalTarget{
			Name: name,
			Prepare: func(ctx context.Context) ([]*approvalOp, error) {
				return prepareAppKeys(ctx, client, issuer, appID, deploymentID, enclaveID, release)
			},
			Preview: func(ctx context.Context) ([]approvalPreview, error) {
				return previewAppKeys(ctx, client, appID, deploymentID, enclaveName)
			},
		})
	}
	for ref, used := range excluded {
		if !used {
			return nil, fmt.Errorf("--exclude %s: no such app on this enclave", ref)
		}
	}
	return targets, nil
}

// previewManagerKey names the manager key, reading only.
func previewManagerKey(ctx context.Context, client *api.Client, enclaveID, enclaveName string) ([]approvalPreview, error) {
	pending, err := client.DataKeyPending(ctx, enclaveID)
	if err != nil {
		return nil, err
	}
	handle := output.Str(pending, "handle")
	if handle == "" {
		return nil, fmt.Errorf("the platform named no key")
	}
	return []approvalPreview{{Kind: "manager /data key", Enclave: enclaveName, Handle: handle}}, nil
}

// previewAppKeys names an app's key and registry credential, reading only.
func previewAppKeys(ctx context.Context, client *api.Client, appID, deploymentID, enclaveName string) ([]approvalPreview, error) {
	app, err := client.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	handle := output.Str(app, "vault_key_handle")
	if handle == "" {
		return nil, nil // no vault-backed key: nothing to promote
	}
	versionID, err := deployedVersion(ctx, client, appID, deploymentID)
	if err != nil {
		return nil, err
	}
	name := output.Str(app, "display_name")
	if name == "" {
		name = output.Str(app, "name")
	}
	ops := []approvalPreview{{Kind: "app key", Enclave: enclaveName, App: name, Version: versionID, Handle: handle}}
	if cred := output.Str(app, "registry_secret_handle"); cred != "" {
		ops = append(ops, approvalPreview{Kind: "registry credential", Enclave: enclaveName, App: name, Version: versionID, Handle: cred})
	}
	return ops, nil
}

func prepareManagerKey(ctx context.Context, client *api.Client, issuer, enclaveID, enclaveName, release string, sources func(*api.VaultDirectory) *secrets.SourceGroup) ([]*approvalOp, error) {
	staged, err := client.StageDataKey(ctx, enclaveID, release)
	if err != nil {
		return nil, fmt.Errorf("stage: %w", err)
	}
	handle := output.Str(staged, "handle")
	if handle == "" {
		return nil, fmt.Errorf("stage: the platform named no key")
	}
	stage, err := agreedStage(staged["vaults"], managerStageFields, vaultQuorum)
	if err != nil {
		return nil, err
	}
	if stage.admitted {
		return []*approvalOp{admittedOp(handle, enclaveName, "manager /data key")}, nil
	}
	// The audience of the vaults holding the manager key ("" from a control
	// plane that does not report it: the platform's own).
	audience, err := vaultApprovalAudience(output.Str(staged, "oidc_audience"))
	if err != nil {
		return nil, err
	}
	pendingID, policyVersion := stage.pending, stage.version
	pending, err := client.DataKeyPending(ctx, enclaveID)
	if err != nil {
		return nil, fmt.Errorf("read the staged profile: %w", err)
	}
	digest, err := pendingDigest(pending["vaults"], "Pending", pendingID)
	if err != nil {
		return nil, err
	}
	display := map[string]string{"app_name": "Enclave manager: " + enclaveName, "version": path.Base(release), "key_type": "manager data key"}
	// The manager key's vaults, from the constellation the stage names: its
	// policy there says whether the promote takes a binding v2 approval.
	cid := output.Str(staged, "constellation_id")
	if cid == "" {
		return nil, fmt.Errorf("the platform does not name the vaults of the manager key %s, so its policy cannot be read", handle)
	}
	var dir *api.VaultDirectory
	if sources != nil {
		dir, err = client.VaultSourceDirectoryAt(ctx, cid)
	} else {
		dir, err = client.VaultDirectoryAt(ctx, cid)
	}
	if err != nil {
		return nil, fmt.Errorf("the manager key's vaults: %w", err)
	}
	t := secrets.KeyTarget{Handle: handle, Endpoints: dir.Endpoints, MRENCLAVE: dir.MRENCLAVE, AttServer: dir.AttestationServer}
	if sources != nil {
		t.Source = sources(dir)
	}
	v2, err := promoteV2(ctx, issuer, audience, t, digest, policyVersion, display)
	if err != nil {
		return nil, err
	}
	return []*approvalOp{{
		V2: v2,
		BatchEntry: secrets.BatchEntry{
			Operation: "promote", Handle: handle, MeasurementDigest: digest, PolicyVersion: policyVersion,
			Context: display,
		},
		Audience: audience,
		Name:     enclaveName,
		Kind:     "manager /data key",
		Apply: func(ctx context.Context, token string) (string, error) {
			res, err := client.PromoteDataKey(ctx, enclaveID, pendingID, token)
			if err != nil {
				return "", err
			}
			return quorumNote(countSuccesses(res["vaults"], "Success"))
		},
	}}, nil
}

// prepareAppKeys stages an app for the release and returns the promote of its
// key and, for a private image, of its registry credential.
func prepareAppKeys(ctx context.Context, client *api.Client, issuer, appID, deploymentID, enclaveID, release string) ([]*approvalOp, error) {
	app, err := client.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	handle := output.Str(app, "vault_key_handle")
	if handle == "" {
		return nil, nil // no vault-backed key: nothing to promote
	}
	versionID, err := deployedVersion(ctx, client, appID, deploymentID)
	if err != nil {
		return nil, err
	}
	// The app key and its registry credential live on the same vaults: their
	// promotes need a token of the audience those vaults accept.
	tgt, err := client.GetVaultExportTarget(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("the key's vaults: %w", err)
	}
	audience, err := vaultApprovalAudience(tgt.OIDCAudience)
	if err != nil {
		return nil, err
	}
	staged, err := client.StageProfileForRelease(ctx, appID, versionID, enclaveID, release)
	if err != nil {
		return nil, fmt.Errorf("stage: %w", err)
	}
	if msg := output.Str(staged, "registry_cred_error"); msg != "" {
		return nil, fmt.Errorf("stage the registry credential: %s", msg)
	}
	stage, err := agreedStage(staged["vaults"], appStageFields, vaultQuorum)
	if err != nil {
		return nil, err
	}
	name := output.Str(app, "display_name")
	if name == "" {
		name = output.Str(app, "name")
	}
	display := promoteApprovalContext(ctx, client, appID, versionID)
	var ops []*approvalOp
	if stage.admitted {
		ops = append(ops, admittedOp(handle, name, "app key"))
	} else {
		pendingID := stage.pending
		digest, policyVersion, err := pendingStepUpBinding(ctx, client, appID, versionID, int(pendingID))
		if err != nil {
			return nil, err
		}
		v2, err := promoteV2(ctx, issuer, audience, keyTargetOf(tgt, handle), digest, uint64(policyVersion), withKeyType(display, "app key"))
		if err != nil {
			return nil, err
		}
		ops = append(ops, &approvalOp{
			V2: v2,
			BatchEntry: secrets.BatchEntry{
				Operation: "promote", Handle: handle, MeasurementDigest: digest, PolicyVersion: uint64(policyVersion),
				Context: withKeyType(display, "app key"),
			},
			Audience: audience,
			Name:     name,
			Kind:     "app key",
			Apply: func(ctx context.Context, token string) (string, error) {
				sc := *client
				sc.Token = token
				res, err := sc.PromoteProfile(ctx, appID, versionID, int(pendingID), nil)
				if err != nil {
					return "", err
				}
				return quorumNote(int(jsonNum(res["promoted"])))
			},
		})
	}

	cred, ok := staged["registry_cred"].(map[string]interface{})
	if !ok {
		return ops, nil
	}
	credHandle := output.Str(app, "registry_secret_handle")
	if credHandle == "" {
		credHandle = "apps.privasys.org/" + strings.ReplaceAll(appID, "-", "") + "/registry-cred/default"
	}
	credStage, err := agreedStage(cred["vaults"], appStageFields, vaultQuorum)
	if err != nil {
		return nil, fmt.Errorf("registry credential: %w", err)
	}
	if credStage.admitted {
		return append(ops, admittedOp(credHandle, name, "registry credential")), nil
	}
	credPending, credVersion := credStage.pending, credStage.version
	listed, err := client.ListPending(ctx, appID, versionID)
	if err != nil {
		return nil, fmt.Errorf("read the staged credential: %w", err)
	}
	listedCred, _ := listed["registry_cred"].(map[string]interface{})
	credDigest, err := pendingDigest(listedCred["vaults"], "pending", credPending)
	if err != nil {
		return nil, fmt.Errorf("registry credential: %w", err)
	}
	credV2, err := promoteV2(ctx, issuer, audience, keyTargetOf(tgt, credHandle), credDigest, credVersion, withKeyType(display, "registry credential"))
	if err != nil {
		return nil, fmt.Errorf("registry credential: %w", err)
	}
	return append(ops, &approvalOp{
		V2: credV2,
		BatchEntry: secrets.BatchEntry{
			Operation: "promote", Handle: credHandle, MeasurementDigest: credDigest, PolicyVersion: credVersion,
			Context: withKeyType(display, "registry credential"),
		},
		Audience: audience,
		Name:     name,
		Kind:     "registry credential",
		Apply: func(ctx context.Context, token string) (string, error) {
			sc := *client
			sc.Token = token
			res, err := sc.PromoteRegistryCred(ctx, appID, versionID, credPending)
			if err != nil {
				return "", err
			}
			promoted, _ := res["registry_cred"].(map[string]interface{})
			return quorumNote(int(jsonNum(promoted["promoted"])))
		},
	}), nil
}

func withKeyType(base map[string]string, keyType string) map[string]string {
	out := make(map[string]string, len(base)+1)
	for k, v := range base {
		out[k] = v
	}
	out["key_type"] = keyType
	return out
}

// deployedVersion finds the version a placed deployment runs, so a stage never
// falls back on a default version.
func deployedVersion(ctx context.Context, client *api.Client, appID, deploymentID string) (string, error) {
	deployments, err := client.ListDeployments(ctx, appID)
	if err != nil {
		return "", err
	}
	for _, d := range deployments {
		if output.Str(d, "id") == deploymentID {
			if v := output.Str(d, "version_id"); v != "" {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("deployment %s names no version", deploymentID)
}

// stageFields names the fields of one vault's stage result: the manager key's
// route returns the vault client's own field names, the app routes their JSON.
type stageFields struct{ ok, pending, version, admitted string }

var (
	managerStageFields = stageFields{"Success", "PendingID", "PolicyVersion", "AutoPromoted"}
	appStageFields     = stageFields{"ok", "pending_id", "policy_version", "auto_promoted"}
)

// stagedKey is what a quorum of vaults agreed a stage did.
type stagedKey struct {
	pending  uint32
	version  uint64
	admitted bool // the key already admits the profile: no pending, no promote
}

// agreedStage reads what a quorum of vaults reported for a stage. The platform
// omits a zero, and pending id 0 is real unless the vault says the profile was
// accepted without a promote, as it does when the key already admits it.
func agreedStage(vaults interface{}, f stageFields, quorum int) (stagedKey, error) {
	list, _ := vaults.([]interface{})
	counts := map[stagedKey]int{}
	for _, v := range list {
		m, _ := v.(map[string]interface{})
		if m[f.ok] != true {
			continue
		}
		if m[f.admitted] == true {
			counts[stagedKey{admitted: true}]++
			continue
		}
		counts[stagedKey{pending: uint32(jsonNum(m[f.pending])), version: uint64(jsonNum(m[f.version]))}]++
	}
	var agreed []stagedKey
	for s, n := range counts {
		if n >= quorum {
			agreed = append(agreed, s)
		}
	}
	if len(agreed) != 1 {
		return stagedKey{}, fmt.Errorf("no %d vaults agree on what was staged (%d answered)", quorum, len(list))
	}
	return agreed[0], nil
}

// admittedOp reports a key that already admits the release.
func admittedOp(handle, name, kind string) *approvalOp {
	return &approvalOp{BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: handle}, Name: name, Kind: kind, Admitted: true}
}

// pendingDigest computes the binding digest of a staged profile as the vault
// will. Every vault holding this pending id must hold the same profile.
func pendingDigest(vaults interface{}, pendingKey string, pendingID uint32) (string, error) {
	list, _ := vaults.([]interface{})
	digest := ""
	for _, v := range list {
		m, _ := v.(map[string]interface{})
		pending, _ := m[pendingKey].([]interface{})
		for _, p := range pending {
			pm, _ := p.(map[string]interface{})
			if uint32(jsonNum(pm["id"])) != pendingID {
				continue
			}
			profile, _ := pm["profile"].(map[string]interface{})
			d := profileBindingDigest(profile)
			if digest != "" && d != digest {
				return "", fmt.Errorf("the vaults hold different profiles under pending #%d", pendingID)
			}
			digest = d
		}
	}
	if digest == "" {
		return "", fmt.Errorf("pending profile #%d was not found on any vault", pendingID)
	}
	return digest, nil
}

// profileBindingDigest is the vault's promote target of a staged profile as the
// control plane lists it: vault.ProfileBindingDigest, which also writes the
// platform lines of pinned hardware (wire formats §14.4). A profile that does
// not read as one gives "", which no vault's digest equals.
func profileBindingDigest(profile map[string]interface{}) string {
	b, err := json.Marshal(profile)
	if err != nil {
		return ""
	}
	var p vault.AttestationProfile
	if err := json.Unmarshal(b, &p); err != nil {
		return ""
	}
	return vault.ProfileBindingDigest(p)
}

func countSuccesses(vaults interface{}, okKey string) int {
	list, _ := vaults.([]interface{})
	n := 0
	for _, v := range list {
		if m, _ := v.(map[string]interface{}); m[okKey] == true {
			n++
		}
	}
	return n
}

// quorumNote turns a vault count into the outcome of a promote.
func quorumNote(promoted int) (string, error) {
	if promoted < vaultQuorum {
		return "", fmt.Errorf("promoted on %d vaults, %d needed", promoted, vaultQuorum)
	}
	return fmt.Sprintf("promoted on %d vaults", promoted), nil
}

// keyTargetOf is where an app's key (or its registry credential, on the same
// vaults) lives.
func keyTargetOf(t *api.VaultExportTarget, handle string) secrets.KeyTarget {
	return secrets.KeyTarget{Handle: handle, Endpoints: t.Endpoints, MRENCLAVE: t.MRENCLAVE, AttServer: t.AttestationServer}
}
