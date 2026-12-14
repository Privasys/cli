// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// VaultDirectory is a constellation's addressing: the pin, attestation server
// and vault endpoints, from the directory (GET /api/v1/vaults). Used to
// dial the constellation for in-enclave key operations (sign, get-public).
//
// Members the directory names as lost (lost_at set: an admin declared them
// gone for good) are left out of Endpoints and listed in Lost. Nothing else
// leaves a member out: a disabled member that is alive still holds its keys,
// and an unreachable one fails the operation, to be retried.
type VaultDirectory struct {
	ID                string
	Name              string
	MRENCLAVE         string
	AttestationServer string
	Endpoints         []string
	// OIDCAudience is the audience the constellation's vaults accept a
	// bearer for ("" from an older control plane: the default audience).
	OIDCAudience string
	// Members names the members in Endpoints, in the same order.
	Members []VaultMember
	// Lost are the members left out because the directory names them lost.
	Lost []VaultMember
	// Threshold is the group's threshold (2 when the directory records none).
	Threshold int
	// DestroyedMarks are the signed statements the control plane carries for
	// the group's lost members (destroyed with their host, or withdrawn).
	// Unverified: only secrets.VerifyDestroyedMarks makes one count.
	DestroyedMarks []DestroyedMark
	// Active says the group is the platform's active one; Deprecated that it
	// is draining (deprecated_at set). A group both deprecated and not active
	// is being retired.
	Active     bool
	Deprecated bool
}

// Retired reports whether the group is deprecated and not active.
func (d *VaultDirectory) Retired() bool { return d.Deprecated && !d.Active }

// DestroyedMark is a statement's exact bytes and the step-up token approving
// them, as the control plane carries it.
type DestroyedMark struct {
	Statement     []byte `json:"statement"`
	ApprovalToken string `json:"approval_token"`
}

// VaultMember is one member of a vault group, as the directory names it.
type VaultMember struct {
	ID         string
	Name       string
	Site       string
	Endpoint   string
	LostReason string
	LostAt     time.Time
}

// ErrTooFewLiveMembers: with its lost members left out, a vault group has too
// few members for an operation to go on without an admin's source_gone.
var ErrTooFewLiveMembers = errors.New("too few vault members are left")

// defaultVaultThreshold is a group's threshold when the directory records none,
// as the control plane counts it.
const defaultVaultThreshold = 2

// VaultDirectory fetches the active constellation's addressing.
func (c *Client) VaultDirectory(ctx context.Context) (*VaultDirectory, error) {
	return c.VaultDirectoryAt(ctx, "")
}

// VaultDirectoryAt fetches one constellation's addressing: a key's home, which
// may no longer be the active constellation after a vault roll. An empty id
// means the active one.
func (c *Client) VaultDirectoryAt(ctx context.Context, constellationID string) (*VaultDirectory, error) {
	d, err := c.vaultDirectory(ctx, constellationID)
	if err != nil {
		return nil, err
	}
	if len(d.Lost) > 0 {
		if err := d.CheckLiveMembers(nil); err != nil {
			return nil, err
		}
		c.TellLost(d)
	}
	return d, nil
}

// VaultSourceDirectoryAt is VaultDirectoryAt for the group a key is approved
// on, where the key owner's signed destroyed marks may count. It does not
// check the group's members: the caller verifies the marks against the key's
// policy, then calls CheckLiveMembers and TellLost.
func (c *Client) VaultSourceDirectoryAt(ctx context.Context, constellationID string) (*VaultDirectory, error) {
	return c.vaultDirectory(ctx, constellationID)
}

func (c *Client) vaultDirectory(ctx context.Context, constellationID string) (*VaultDirectory, error) {
	path := "/api/v1/vaults"
	if constellationID != "" {
		path += "?constellation=" + url.QueryEscape(constellationID)
	}
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		return nil, err
	}
	var resp struct {
		Constellation *struct {
			ID                string  `json:"id"`
			Name              string  `json:"name"`
			Mrenclave         string  `json:"mrenclave"`
			AttestationServer string  `json:"attestation_server"`
			OIDCAudience      string  `json:"oidc_audience"`
			Threshold         *int    `json:"threshold"`
			Active            bool    `json:"active"`
			DeprecatedAt      *string `json:"deprecated_at"`
		} `json:"constellation"`
		Vaults []struct {
			ID         string  `json:"id"`
			Name       string  `json:"name"`
			Site       string  `json:"site"`
			Host       string  `json:"host"`
			Port       int     `json:"port"`
			LostAt     *string `json:"lost_at"`
			LostReason string  `json:"lost_reason"`
		} `json:"vaults"`
		DestroyedMarks []DestroyedMark `json:"destroyed_marks"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if resp.Constellation == nil {
		return nil, fmt.Errorf("no active vault constellation is configured")
	}
	d := &VaultDirectory{
		ID:                resp.Constellation.ID,
		Name:              resp.Constellation.Name,
		MRENCLAVE:         resp.Constellation.Mrenclave,
		AttestationServer: resp.Constellation.AttestationServer,
		OIDCAudience:      resp.Constellation.OIDCAudience,
		Threshold:         defaultVaultThreshold,
		Active:            resp.Constellation.Active,
		Deprecated:        resp.Constellation.DeprecatedAt != nil && *resp.Constellation.DeprecatedAt != "",
	}
	if t := resp.Constellation.Threshold; t != nil && *t > 0 {
		d.Threshold = *t
	}
	for _, v := range resp.Vaults {
		m := VaultMember{ID: v.ID, Name: v.Name, Site: v.Site, Endpoint: fmt.Sprintf("%s:%d", v.Host, v.Port)}
		// Only the directory's lost_at leaves a member out, never a failed
		// dial or a disabled flag.
		if v.LostAt != nil && *v.LostAt != "" {
			m.LostReason = v.LostReason
			at, err := time.Parse(time.RFC3339Nano, *v.LostAt)
			if err != nil {
				return nil, fmt.Errorf("the directory's lost_at for %s does not read: %w", m.Endpoint, err)
			}
			m.LostAt = at
			d.Lost = append(d.Lost, m)
			continue
		}
		d.Members = append(d.Members, m)
		d.Endpoints = append(d.Endpoints, m.Endpoint)
	}
	d.DestroyedMarks = resp.DestroyedMarks
	return d, nil
}

// CheckLiveMembers refuses a group whose live members, counted as distinct
// member ids, are fewer than max(threshold, 2) or not a majority of the group:
// the counts an admin's source_gone asks for. Past them, an operation waits
// for that decision rather than going on with what is left.
//
// destroyed names lost members, by endpoint as the directory gives it, that
// the key owner's verified marks say were destroyed with their host: they
// leave the group's count entirely.
func (d *VaultDirectory) CheckLiveMembers(destroyed map[string]bool) error {
	key := func(m VaultMember) string {
		if m.ID != "" {
			return m.ID
		}
		return m.Endpoint
	}
	live, all := map[string]bool{}, map[string]bool{}
	for _, m := range d.Members {
		live[key(m)] = true
		all[key(m)] = true
	}
	for _, m := range d.Lost {
		if destroyed[m.Endpoint] {
			continue
		}
		all[key(m)] = true
	}
	need := d.Threshold
	if need < 2 {
		need = 2
	}
	if len(live) < need || 2*len(live) <= len(all) {
		return fmt.Errorf("%w: the vault group %s has %d of its %d counted members left after %d marked lost (%d of them destroyed, per the key owner's statements), and needs at least %d and a majority. Its keys wait for an admin's source_gone or the owner's statements",
			ErrTooFewLiveMembers, d.Name, len(live), len(all), len(d.Lost), len(destroyed), need)
	}
	return nil
}

// LiveConstellation is a constellation that still serves keys.
type LiveConstellation struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// LiveVaultConstellations lists the constellations that still serve keys, the
// active one first, then the others newest first (GET /api/v1/vaults/constellations).
// A key with no recorded home (a user secret) is looked for in this order.
func (c *Client) LiveVaultConstellations(ctx context.Context) ([]LiveConstellation, error) {
	var resp struct {
		Constellations []LiveConstellation `json:"constellations"`
	}
	if err := c.getJSON(ctx, "/api/v1/vaults/constellations", &resp); err != nil {
		return nil, err
	}
	return resp.Constellations, nil
}

// StoreDestroyedMark hands a signed destroyed mark to the control plane, which
// stores and carries it (POST /api/v1/admin/vault-constellations/{id}/destroyed-marks,
// manager role). It cannot make one: only the key owner's step-up does.
func (c *Client) StoreDestroyedMark(ctx context.Context, constellationID string, m DestroyedMark) (map[string]interface{}, error) {
	var out map[string]interface{}
	err := c.do(ctx, http.MethodPost, "/api/v1/admin/vault-constellations/"+url.PathEscape(constellationID)+"/destroyed-marks", m, &out)
	return out, err
}
