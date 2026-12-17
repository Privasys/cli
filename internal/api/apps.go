// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// do performs an authenticated request with an optional JSON body and decodes
// the JSON response into out (out may be nil to discard).
func (c *Client) do(ctx context.Context, method, path string, body, out interface{}) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	c.authorize(req)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err := statusError(resp.StatusCode, data); err != nil {
		return err
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// CreateApp creates an app from the given request body (CreateAppRequest shape).
func (c *Client) CreateApp(ctx context.Context, body map[string]interface{}) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// InstanceSizes lists the Confidential-* container VM sizes and rates
// (GET /api/v1/catalog/instance-sizes).
func (c *Client) InstanceSizes(ctx context.Context) ([]map[string]interface{}, error) {
	var out struct {
		Sizes []map[string]interface{} `json:"sizes"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/catalog/instance-sizes", nil, &out); err != nil {
		return nil, err
	}
	return out.Sizes, nil
}

// UpdateStoreListing sets an app's App Store listing fields (PUT
// /apps/{id}/store). A Description and Category are required before the app can
// be deployed or published. Only the keys present in fields are sent.
func (c *Client) UpdateStoreListing(ctx context.Context, id string, fields map[string]interface{}) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPut, "/api/v1/apps/"+id+"/store", fields, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// VaultExportTarget describes where an app's owner-exportable data key lives,
// so the CLI can export it directly from the vaults over RA-TLS.
type VaultExportTarget struct {
	Handle            string   `json:"handle"`
	Endpoints         []string `json:"endpoints"`
	MRENCLAVE         string   `json:"mrenclave"`
	AttestationServer string   `json:"attestation_server"`
	Threshold         int      `json:"threshold"`
	RequireStepUp     bool     `json:"require_step_up"`
	// OIDCAudience is the audience the key's vaults accept ("" from an
	// older control plane: the default audience).
	OIDCAudience string `json:"oidc_audience"`
}

// GetVaultExportTarget resolves the vault target for exporting an app's data
// key (GET /apps/{id}/vault-export-target). Owner-only on the server.
func (c *Client) GetVaultExportTarget(ctx context.Context, id string) (*VaultExportTarget, error) {
	var out VaultExportTarget
	if err := c.do(ctx, http.MethodGet, "/api/v1/apps/"+id+"/vault-export-target", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteApp deletes an app by id, keeping its volume and backups.
func (c *Client) DeleteApp(ctx context.Context, id string) error {
	_, err := c.DeleteAppWith(ctx, id, false, false)
	return err
}

// DeleteAppWith deletes an app. Its encrypted volume and its backups survive
// it, and keep billing, unless withVolume or withBackups deletes them with it:
// the safe default. It returns the platform's message, which says what was kept.
func (c *Client) DeleteAppWith(ctx context.Context, id string, withVolume, withBackups bool) (string, error) {
	q := url.Values{}
	if withVolume {
		q.Set("with_volume", "true")
	}
	if withBackups {
		q.Set("with_backups", "true")
	}
	path := "/api/v1/apps/" + id
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out struct {
		Message string `json:"message"`
	}
	err := c.do(ctx, http.MethodDelete, path, nil, &out)
	return out.Message, err
}

// CheckName reports whether an app name is available.
func (c *Client) CheckName(ctx context.Context, name string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/apps/check-name?name="+name, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// MaxWasmUpload is the largest .wasm the platform takes (32 MiB).
const MaxWasmUpload = 32 << 20

// CheckWasmFile checks a .wasm before it is uploaded: the name must end in
// .wasm, and the file must start with the WebAssembly magic ("\0asm") and be
// no larger than MaxWasmUpload. The platform takes only .wasm files, which
// its builder compiles; it never takes a compiled .cwasm.
func CheckWasmFile(path string) error {
	if !strings.EqualFold(filepath.Ext(path), ".wasm") {
		return fmt.Errorf("%s: the file must be a .wasm (WebAssembly module or component)", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() > MaxWasmUpload {
		return fmt.Errorf("%s is %d bytes; the platform takes a .wasm of up to %d bytes (32 MiB)", path, st.Size(), MaxWasmUpload)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil || !bytes.Equal(head, []byte{0x00, 0x61, 0x73, 0x6d}) {
		return fmt.Errorf("%s is not WebAssembly (it does not start with \\0asm)", path)
	}
	return nil
}

// UploadAppWasm uploads the first module of a wasm app as a .wasm (multipart
// field "file"). The platform creates the app's first version and has its
// builder compile it; the returned version carries the .wasm's SHA-256
// (wasm_hash) and its build (build_id).
func (c *Client) UploadAppWasm(ctx context.Context, id, path string) (map[string]interface{}, error) {
	return c.uploadWasm(ctx, "/api/v1/apps/"+url.PathEscape(id)+"/wasm", path, "")
}

// UploadVersionWasm uploads a .wasm as a new version of a wasm app. version
// is an optional semver label (vX.Y.Z); "" auto-bumps the patch.
func (c *Client) UploadVersionWasm(ctx context.Context, id, path, version string) (map[string]interface{}, error) {
	return c.uploadWasm(ctx, "/api/v1/apps/"+url.PathEscape(id)+"/versions/wasm", path, version)
}

func (c *Client) uploadWasm(ctx context.Context, route, path, version string) (map[string]interface{}, error) {
	if err := CheckWasmFile(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if version != "" {
		if err := mw.WriteField("version", version); err != nil {
			return nil, err
		}
	}
	fw, err := mw.CreateFormFile("file", filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(fw, f); err != nil {
		return nil, err
	}
	mw.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+route, &buf)
	if err != nil {
		return nil, err
	}
	c.authorize(req)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("upload error %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out map[string]interface{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("upload: unreadable answer: %w", err)
	}
	return out, nil
}

// ListVersions returns an app's versions.
func (c *Client) ListVersions(ctx context.Context, id string) ([]map[string]interface{}, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/versions", &raw); err != nil {
		return nil, err
	}
	return unwrapList(raw, "versions")
}

// CreateVersion records a new version. The body is source-aware (the server
// branches on the app's source_type): {commit_url} for github, {image} for
// package, {channel} for cloud_image, plus an optional {version} semver.
func (c *Client) CreateVersion(ctx context.Context, id string, body map[string]string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+id+"/versions", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeployVersion deploys a version. Placement is by `location` (the adopter
// picks a location, the platform resolves the host) or by explicit
// `enclaveID` (admin/back-compat); pass one. instanceSize optionally sets this
// deployment's Confidential-* size (empty = the app's default); a redeploy
// with a different size is the resize primitive.
func (c *Client) DeployVersion(ctx context.Context, id, versionID, enclaveID, location, instanceSize, tenancy, instanceID string, storageGB int) (map[string]interface{}, error) {
	body := map[string]interface{}{}
	if enclaveID != "" {
		body["enclave_id"] = enclaveID
	}
	if location != "" {
		body["location"] = location
	}
	if instanceSize != "" {
		body["instance_size"] = instanceSize
	}
	if tenancy != "" {
		body["tenancy"] = tenancy
	}
	if instanceID != "" {
		body["instance_id"] = instanceID
	}
	if storageGB > 0 {
		// Sizes the app's volume on FIRST deploy only (1G default); an
		// existing volume keeps its size — growing is `volumes resize`.
		body["storage_gb"] = storageGB
	}
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/deploy",
		body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeployVersionRestoring deploys a version and fills the app's volume from one
// of its backups first (snapshotID from `apps backup list`, or "latest"). The
// volume must be absent on the target enclave: a restore never overwrites data.
func (c *Client) DeployVersionRestoring(ctx context.Context, id, versionID, enclaveID, location string, storageGB int, snapshotID string) (map[string]interface{}, error) {
	body := map[string]interface{}{"restore_snapshot_id": snapshotID}
	if enclaveID != "" {
		body["enclave_id"] = enclaveID
	}
	if location != "" {
		body["location"] = location
	}
	if storageGB > 0 {
		body["storage_gb"] = storageGB
	}
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/deploy",
		body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeployLocations lists the locations an app can deploy to (adopter-facing).
func (c *Client) DeployLocations(ctx context.Context, id string) ([]map[string]interface{}, error) {
	var out struct {
		Locations []map[string]interface{} `json:"locations"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/apps/"+id+"/deploy-locations", nil, &out); err != nil {
		return nil, err
	}
	return out.Locations, nil
}

// StageProfile stages a pending vault key profile for a version's measurement
// (MRTD + image digest on the target enclave). Owner-only.
func (c *Client) StageProfile(ctx context.Context, id, versionID, enclaveID string) (map[string]interface{}, error) {
	return c.StageProfileForRelease(ctx, id, versionID, enclaveID, "")
}

// StageProfileForRelease stages the measurement the app will have once the
// enclave runs an OS release (a tag, or the release's https URL): the
// enclave's live MRTD with that release's predicted RTMRs. Promoted before a
// host roll, the app's key unlocks at boot. An empty release stages the
// enclave as it runs now.
func (c *Client) StageProfileForRelease(ctx context.Context, id, versionID, enclaveID, release string) (map[string]interface{}, error) {
	body := map[string]string{"enclave_id": enclaveID}
	setOSRelease(body, release)
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/stage",
		body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// setOSRelease names an OS release in a stage request: a tag, or its https URL.
func setOSRelease(body map[string]string, release string) {
	switch {
	case strings.HasPrefix(release, "https://"):
		body["os_release_url"] = release
	case release != "":
		body["os_release_tag"] = release
	}
}

// PromoteRegistryCred promotes a staged profile on the app's registry
// credential alone, with that credential's own step-up token as the bearer. The
// platform answers 200 only with a quorum of vaults.
func (c *Client) PromoteRegistryCred(ctx context.Context, id, versionID string, pendingID uint32) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/promote",
		map[string]uint32{"registry_cred_pending_id": pendingID}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ConfirmSurfaces records the owner's confirmation that the routes a version
// serves in the clear (its static shell and public routes) carry no personal
// data. entries must name exactly those routes, as the platform lists them.
func (c *Client) ConfirmSurfaces(ctx context.Context, id, versionID string, entries []string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/surfaces/confirm",
		map[string]interface{}{"entries": entries}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListPending returns the pending vault key profiles for a version, with the
// staged measurement and per-vault K-of-N progress. Owner-only.
func (c *Client) ListPending(ctx context.Context, id, versionID string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/versions/"+versionID+"/pending", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// PromoteProfile promotes (approves) a staged profile, authorizing the new
// measurement so the vault releases the data key to it. Owner-only.
func (c *Client) PromoteProfile(ctx context.Context, id, versionID string, pendingID int, approvals json.RawMessage) (map[string]interface{}, error) {
	var out map[string]interface{}
	body := map[string]interface{}{"pending_id": pendingID}
	// Pinned approvers' proofs (wire formats §13.3, §15.4), only when the
	// key's rule asks for some: the control plane passes them to the vaults
	// in binding.approvals.
	if len(approvals) != 0 {
		body["approvals"] = approvals
	}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/promote",
		body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetDependencies sets (or clears, when deps is nil) the app's attested
// cross-enclave dependency set. deps is the dependency-set JSON (an array of
// entries or {"entries":[...]}).
func (c *Client) SetDependencies(ctx context.Context, id string, deps json.RawMessage) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPatch,
		"/api/v1/apps/"+id+"/dependencies",
		map[string]json.RawMessage{"dependencies": deps}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetAllowedCallers sets the app's ingress allowed-caller set: which attested
// caller identities may open an ingress mutual-RA-TLS handshake to this app. The
// callee-side mirror of SetDependencies. A nil/empty set clears the restriction.
func (c *Client) SetAllowedCallers(ctx context.Context, id string, callers json.RawMessage) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPatch,
		"/api/v1/apps/"+id+"/allowed-callers",
		map[string]json.RawMessage{"allowed_callers": callers}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeProfile drops a staged-but-unpromoted profile. Owner-only.
func (c *Client) RevokeProfile(ctx context.Context, id, versionID string, pendingID int) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/revoke",
		map[string]int{"pending_id": pendingID}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RotateKey rotates the app's vault-backed volume KEK without re-encrypting
// data: it provisions a new key generation, re-keys the running container's
// LUKS keyslots online, advances the key handle, and retires the old
// generation. enclaveID is the enclave the app currently runs on. Owner-only.
// acceptNewCertAccount: see NewCertificateAccountDomains.
func (c *Client) RotateKey(ctx context.Context, id, versionID, enclaveID string, acceptNewCertAccount bool) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/versions/"+versionID+"/rotate-key",
		acceptCertificateAccount(map[string]interface{}{"enclave_id": enclaveID}, acceptNewCertAccount), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// MigrateConstellation moves the app's vault-backed volume key onto a new
// constellation without re-encrypting data (graceful vault rotation). Empty
// targetConstellationID = the active constellation. Owner-only.
// acceptNewCertAccount: see NewCertificateAccountDomains.
func (c *Client) MigrateConstellation(ctx context.Context, id, targetConstellationID string, acceptNewCertAccount bool) (map[string]interface{}, error) {
	body := acceptCertificateAccount(map[string]interface{}{}, acceptNewCertAccount)
	if targetConstellationID != "" {
		body["target_constellation_id"] = targetConstellationID
	}
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/migrate-constellation", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AppMeasurements lists the TEE measurements authorised on the app's vault
// volume key, marking the current running one and which are retirable.
func (c *Client) AppMeasurements(ctx context.Context, id string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/measurements", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RetireMeasurement removes a superseded measurement (by its OID-3.2 workload
// digest) from the app's vault key policy, so an old version can no longer
// reconstruct the key. The current running measurement can never be retired.
func (c *Client) RetireMeasurement(ctx context.Context, id, digest string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost,
		"/api/v1/apps/"+id+"/retire-measurement",
		map[string]string{"measurement_digest": digest}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListDeployments returns an app's deployments.
func (c *Client) ListDeployments(ctx context.Context, id string) ([]map[string]interface{}, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/deployments", &raw); err != nil {
		return nil, err
	}
	return unwrapList(raw, "deployments")
}

// StopDeployment stops a running deployment.
func (c *Client) StopDeployment(ctx context.Context, id, deploymentID string, force bool) (map[string]interface{}, error) {
	path := "/api/v1/apps/" + id + "/deployments/" + deploymentID + "/stop"
	if force {
		path += "?force=true"
	}
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, path, map[string]interface{}{}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CompatibleEnclaves lists enclaves an app can be deployed to.
func (c *Client) CompatibleEnclaves(ctx context.Context, id string) ([]map[string]interface{}, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/compatible-enclaves", &raw); err != nil {
		return nil, err
	}
	return unwrapList(raw, "enclaves")
}

// Schema returns the app's exported function schema (unwraps {status, schema}).
func (c *Client) Schema(ctx context.Context, id string) (map[string]interface{}, error) {
	var env map[string]json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/schema", &env); err != nil {
		return nil, err
	}
	if s, ok := env["schema"]; ok {
		var out map[string]interface{}
		if err := json.Unmarshal(s, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	out := map[string]interface{}{}
	for k, v := range env {
		var anyv interface{}
		json.Unmarshal(v, &anyv)
		out[k] = anyv
	}
	return out, nil
}

// MCP returns the app's MCP tool manifest.
func (c *Client) MCP(ctx context.Context, id string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/mcp", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// (App function calls are direct over RA-TLS — see internal/ratls.Call — not
// proxied through the control plane.)

// ActiveDeploymentHost returns the gateway FQDN of the app's active deployment
// (the SNI the client connects to for direct RA-TLS). The hostname lives on
// the deployment record, not the app record.
func (c *Client) ActiveDeploymentHost(ctx context.Context, appID string) (string, error) {
	deps, err := c.ListDeployments(ctx, appID)
	if err != nil {
		return "", err
	}
	var fallback string
	for _, d := range deps {
		h, _ := d["hostname"].(string)
		if h == "" {
			continue
		}
		switch s, _ := d["status"].(string); s {
		case "active", "deployed", "running":
			return h, nil
		}
		if fallback == "" {
			fallback = h
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("app has no deployment with a hostname (is it deployed?)")
}

// ListBuilds returns an app's build jobs.
func (c *Client) ListBuilds(ctx context.Context, id string) ([]map[string]interface{}, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/builds", &raw); err != nil {
		return nil, err
	}
	return unwrapList(raw, "builds")
}

// GetAppPolicy returns the app's owner-signed policy document, or a nil map
// when it has none.
func (c *Client) GetAppPolicy(ctx context.Context, id string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodGet, "/api/v1/apps/"+id+"/policy", nil, &out); err != nil {
		return nil, err
	}
	redactApprovalToken(out)
	return out, nil
}

// AppPolicyDocument is the seq and the policy document exactly as the
// platform returned it. The enclave digests these bytes, so a comparison must
// use them, never a re-encoded copy (which sorts keys and changes escaping).
type AppPolicyDocument struct {
	Seq      uint64          `json:"seq"`
	Document json.RawMessage `json:"document"`
}

// GetAppPolicyDocument reads the app's policy, keeping the document's bytes.
func (c *Client) GetAppPolicyDocument(ctx context.Context, id string) (*AppPolicyDocument, error) {
	var out AppPolicyDocument
	if err := c.do(ctx, http.MethodGet, "/api/v1/apps/"+id+"/policy", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetAppPolicy uploads a signed policy document. The platform stores and
// delivers it; the enclave verifies the signature, so the envelope must arrive
// byte for byte as it was signed.
func (c *Client) SetAppPolicy(ctx context.Context, id string, envelope json.RawMessage) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPut, "/api/v1/apps/"+id+"/policy", envelope, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetVersion returns one version of an app (its status, image, measurements
// and the routes it serves in the clear).
func (c *Client) GetVersion(ctx context.Context, id, versionID string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/versions/"+versionID, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RecordVersionManifest records the manifest the owner's client read off a
// version's own pinned image (or, for a github version, its privasys.json at
// the version's commit): body is {manifest, source, source_ref[,
// remove_network]}. The control plane refuses a source_ref that is not the
// version's own digest or commit. Owner-only.
func (c *Client) RecordVersionManifest(ctx context.Context, id, versionID string, body map[string]any) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+id+"/versions/"+versionID+"/manifest", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// VersionManifest reads how a version's manifest was recorded: {manifest,
// source (read, cli, hand, legacy, none or unread), source_ref, recorded_by,
// recorded_at, network_dropped}.
func (c *Client) VersionManifest(ctx context.Context, id, versionID string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/apps/"+id+"/versions/"+versionID+"/manifest", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetFederation registers a client's own upstream registration for a provider.
// A certificate credential's reply carries the public certificate to upload.
func (c *Client) SetFederation(ctx context.Context, clientID, provider string, body map[string]interface{}) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPut, "/api/v1/oauth-clients/"+clientID+"/federation/"+provider, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ConfirmFederationRotation says the rotated certificate has been uploaded.
func (c *Client) ConfirmFederationRotation(ctx context.Context, clientID, provider string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/oauth-clients/"+clientID+"/federation/"+provider+"/confirm", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RemoveFederation returns a client's users to the platform's registration.
func (c *Client) RemoveFederation(ctx context.Context, clientID, provider string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/oauth-clients/"+clientID+"/federation/"+provider, nil, nil)
}

// GetFederation lists a client's own registrations, without credential material.
func (c *Client) GetFederation(ctx context.Context, clientID string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.getJSON(ctx, "/api/v1/oauth-clients/"+clientID+"/federation", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// NewestVersionID is the id of the newest of an app's versions: the highest
// version_number, whatever order they are listed in (the control plane lists
// newest first). "" when none carries a number.
func NewestVersionID(vs []map[string]interface{}) string {
	newest, best := "", -1.0
	for _, v := range vs {
		n, ok := v["version_number"].(float64)
		if !ok {
			if s, isStr := v["version_number"].(string); isStr {
				if f, err := strconv.ParseFloat(s, 64); err == nil {
					n, ok = f, true
				}
			}
		}
		if id, _ := v["id"].(string); ok && id != "" && n > best {
			newest, best = id, n
		}
	}
	return newest
}

// RunningVersionID is the version the app's active deployment runs. A key is
// bound to the image that runs, so no running deployment, or several running
// different versions, is an error to resolve by naming the version.
func (c *Client) RunningVersionID(ctx context.Context, appID string) (string, error) {
	deps, err := c.ListDeployments(ctx, appID)
	if err != nil {
		return "", err
	}
	seen := map[string]bool{}
	var running []string
	for _, d := range deps {
		switch s, _ := d["status"].(string); s {
		case "active", "deployed", "running":
			if v, _ := d["version_id"].(string); v != "" && !seen[v] {
				seen[v] = true
				running = append(running, v)
			}
		}
	}
	switch len(running) {
	case 1:
		return running[0], nil
	case 0:
		return "", fmt.Errorf("the app has no running deployment: name the version")
	default:
		return "", fmt.Errorf("the app's deployments run %d different versions (%s): name the version", len(running), strings.Join(running, ", "))
	}
}
