// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
)

// What a security key's approver reads from the vaults itself (wire formats
// §15.13): never from the request.

// ReadMemberPending reads the staged profile id of a key from every member.
// A member that cannot be reached or does not hold it is reported as an
// error: what the approver signs must be what every vault would promote.
func ReadMemberPending(ctx context.Context, d *api.VaultDirectory, tok, attTok, handle string, id uint32) ([]vault.AttestationProfile, error) {
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return nil, err
	}
	out := make([]vault.AttestationProfile, 0, len(d.Endpoints))
	for _, ep := range d.Endpoints {
		c, err := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(tok)})
		if err != nil {
			return nil, fmt.Errorf("read the staged builds on %s: %w", ep, err)
		}
		list, err := c.ListPendingProfiles(ctx, handle)
		c.Close()
		if err != nil {
			return nil, fmt.Errorf("read the staged builds on %s: %w", ep, err)
		}
		found := false
		for _, p := range list {
			if p.ID == id {
				out = append(out, p.Profile)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("%s holds no staged build #%d for this key", ep, id)
		}
	}
	return out, nil
}

// ReadMemberSuccessor reads a delete_after's successor from every member:
// its policy where a member holds it, nil where the member answers that it
// holds no such key. Any other failure is an error.
func ReadMemberSuccessor(ctx context.Context, d *api.VaultDirectory, tok, attTok, handle string) ([]json.RawMessage, error) {
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, 0, len(d.Endpoints))
	for _, ep := range d.Endpoints {
		c, err := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(tok)})
		if err != nil {
			return nil, fmt.Errorf("read the successor on %s: %w", ep, err)
		}
		raw, _, err := c.GetPolicyRaw(ctx, handle)
		c.Close()
		switch {
		case err == nil:
			out = append(out, raw)
		case vaultSaysNotFound(err):
			out = append(out, nil)
		default:
			return nil, fmt.Errorf("read the successor on %s: %w", ep, err)
		}
	}
	return out, nil
}
