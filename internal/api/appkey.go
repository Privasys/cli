// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// CreateAppKeyGrant asks the platform to author the policy of an app's
// owner-held storage key (key_provider byok) for the given version on the given
// enclave, and to mint a creation grant bound to this client's holder-of-key
// leaf (cnf). The response has the same shape as a registry-credential grant.
//
// When the key's recorded group is lost (below its threshold, with lost
// members and no live member holding the key), the answer is a re-home: the
// key's next generation on the active group, with RehomedFrom naming the old
// one. Nothing is recorded until ConfirmRehome.
func (c *Client) CreateAppKeyGrant(ctx context.Context, appID, cnf, enclaveID, versionID string) (*AppKeyGrant, error) {
	body := map[string]interface{}{"cnf_x5t_s256": cnf, "version_id": versionID}
	if enclaveID != "" {
		body["enclave_id"] = enclaveID
	}
	var out AppKeyGrant
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+url.PathEscape(appID)+"/key", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AppKeyGrant is the grant to create an app's key, and where.
type AppKeyGrant struct {
	RegistrySecretResponse
	RehomedFrom *RehomedFrom `json:"rehomed_from,omitempty"`
}

// RehomedFrom is the lost group a re-homed key leaves, and its old handle.
type RehomedFrom struct {
	Group     string `json:"group"`
	GroupName string `json:"group_name"`
	Handle    string `json:"handle"`
}

// ConfirmRehome records a re-homed key once it is on the active group (POST
// /apps/{id}/key/rehomed): the platform checks the handle is the one it
// named (always the answer's, never computed: it may skip generations), that
// the old group is still lost, that the active group holds the key and that
// the key's policy, read with the caller's own sign-in, is the app owner's and
// pinned to this app, then records the handle, the group and the version
// together.
func (c *Client) ConfirmRehome(ctx context.Context, appID, handle, versionID, enclaveID string) (map[string]interface{}, error) {
	body := map[string]interface{}{"handle": handle, "version_id": versionID}
	if enclaveID != "" {
		body["enclave_id"] = enclaveID
	}
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+url.PathEscape(appID)+"/key/rehomed", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RehomePending says whether err is the platform's 409 "rehome_pending": a
// re-homed key was pushed but not confirmed. It names the new handle.
func RehomePending(err error) (string, bool) {
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusConflict {
		return "", false
	}
	var doc struct {
		Code   string `json:"code"`
		Handle string `json:"handle"`
	}
	if se.Decode(&doc) != nil || doc.Code != "rehome_pending" || doc.Handle == "" {
		return "", false
	}
	return doc.Handle, true
}

// AppKeyRotateGrant is the grant for an owner-held key's next generation, plus
// the running version and enclave the rotation runs on.
type AppKeyRotateGrant struct {
	RegistrySecretResponse
	VersionID string `json:"version_id"`
	EnclaveID string `json:"enclave_id"`
}

// RotateAppKeyGrant asks for the creation grant of the app key's next
// generation (bound to this client's holder-of-key leaf, cnf).
// acceptNewCertAccount: see NewCertificateAccountDomains.
func (c *Client) RotateAppKeyGrant(ctx context.Context, appID, cnf string, acceptNewCertAccount bool) (*AppKeyRotateGrant, error) {
	var out AppKeyRotateGrant
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+url.PathEscape(appID)+"/key/rotate",
		acceptCertificateAccount(map[string]interface{}{"cnf_x5t_s256": cnf}, acceptNewCertAccount), &out); err != nil {
		return nil, err
	}
	return &out, nil
}
