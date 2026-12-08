// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
}

// VaultMember is one member of a vault group, as the directory names it.
type VaultMember struct {
	ID         string
	Name       string
	Site       string
	Endpoint   string
	LostReason string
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
			ID                string `json:"id"`
			Name              string `json:"name"`
			Mrenclave         string `json:"mrenclave"`
			AttestationServer string `json:"attestation_server"`
			OIDCAudience      string `json:"oidc_audience"`
			Threshold         *int   `json:"threshold"`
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
			d.Lost = append(d.Lost, m)
			continue
		}
		d.Members = append(d.Members, m)
		d.Endpoints = append(d.Endpoints, m.Endpoint)
	}
	if len(d.Lost) > 0 {
		if err := d.checkLiveMembers(); err != nil {
			return nil, err
		}
		c.tellLost(d)
	}
	return d, nil
}

// checkLiveMembers refuses a group whose live members, counted as distinct
// member ids, are fewer than max(threshold, 2) or not a majority of the group:
// the counts an admin's source_gone asks for. Past them, an operation waits
// for that decision rather than going on with what is left.
func (d *VaultDirectory) checkLiveMembers() error {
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
		all[key(m)] = true
	}
	need := d.Threshold
	if need < 2 {
		need = 2
	}
	if len(live) < need || 2*len(live) <= len(all) {
		return fmt.Errorf("%w: the vault group %s has %d of its %d members left after %d marked lost, and needs at least %d and a majority. Moving its keys past the lost members needs an admin's source_gone",
			ErrTooFewLiveMembers, d.Name, len(live), len(all), len(d.Lost), need)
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
