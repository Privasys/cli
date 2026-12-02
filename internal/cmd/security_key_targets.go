// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// approveReader is what a security key's approver reads from the key's vaults
// to compute an operation's target, beyond the key's policy (wire formats
// §15.13). Nothing here comes from the request.
type approveReader interface {
	// Pending returns staged profile id as each member holds it.
	Pending(id uint32) ([]vault.AttestationProfile, error)
	// Successor returns a key's policy on each member, nil where the member
	// holds no such key.
	Successor(handle string) ([]json.RawMessage, error)
	// StoredForm returns a policy in the vaults' stored form.
	StoredForm(policy json.RawMessage) (json.RawMessage, error)
}

// vaultReader reads from the vaults of a constellation the CLI trusts.
type vaultReader struct {
	ctx         context.Context
	dir         *api.VaultDirectory
	tok, attTok string
	handle      string
}

func (r vaultReader) Pending(id uint32) ([]vault.AttestationProfile, error) {
	return secrets.ReadMemberPending(r.ctx, r.dir, r.tok, r.attTok, r.handle, id)
}

func (r vaultReader) Successor(handle string) ([]json.RawMessage, error) {
	return secrets.ReadMemberSuccessor(r.ctx, r.dir, r.tok, r.attTok, handle)
}

func (r vaultReader) StoredForm(policy json.RawMessage) (json.RawMessage, error) {
	return secrets.VaultCanonicaliser(r.dir, r.tok, r.attTok)(r.ctx, policy)
}

// credentialApprovalTarget computes the operation's target and says in words what it
// does, from the key's policy as every member holds it (cur) and what r reads.
func credentialApprovalTarget(req secrets.ApprovalRequest, cur secrets.MemberPolicy, r approveReader) (target, change string, err error) {
	switch req.Op {
	case vault.BindDelete:
		return "", "DELETE the key. Its material is destroyed on every vault; this cannot be undone.", nil
	case vault.BindExport:
		return "", "EXPORT the key: its material is given to the requester.", nil
	case vault.BindUpdatePolicyFrom:
		if len(req.NewPolicy) == 0 {
			return "", "", errors.New("the request names no new policy")
		}
		newPD, err := vault.PolicyDigestJSON(req.NewPolicy)
		if err != nil {
			return "", "", fmt.Errorf("the new policy: %w", err)
		}
		// The vaults take only a policy in their stored form: check it is,
		// so what is shown here is exactly what they will hold.
		stored, err := r.StoredForm(req.NewPolicy)
		if err != nil && !vault.IsUnsupported(err) {
			return "", "", fmt.Errorf("the vaults' stored form of the new policy: %w", err)
		}
		if err == nil {
			if spd, perr := vault.PolicyDigestJSON(stored); perr != nil || spd != newPD {
				return "", "", errors.New("the new policy is not in the vaults' stored form: the vaults would refuse it")
			}
		}
		if target, err = vault.UpdatePolicyFromTarget(cur.PD, newPD); err != nil {
			return "", "", err
		}
		return target, "CHANGE the key's rules (" + output.VisibleLine(strings.Join(changedFields(cur.Raw, req.NewPolicy), ", ")) + "). The new rules:\n" + indentJSON(req.NewPolicy), nil
	case vault.BindPromote:
		if req.PendingID == nil {
			return "", "", errors.New("the request names no staged build")
		}
		if req.NewPolicy != nil || req.SuccessorHandle != "" {
			return "", "", errors.New("a promote request names only its staged build")
		}
		held, err := r.Pending(*req.PendingID)
		if err != nil {
			return "", "", err
		}
		if len(held) == 0 {
			return "", "", fmt.Errorf("no vault holds staged build #%d", *req.PendingID)
		}
		first, _ := json.Marshal(held[0])
		for _, p := range held[1:] {
			if b, _ := json.Marshal(p); string(b) != string(first) {
				return "", "", fmt.Errorf("the vaults hold different builds under #%d: nothing can be approved until they agree", *req.PendingID)
			}
		}
		target = vault.ProfileBindingDigest(held[0])
		change = fmt.Sprintf("PROMOTE staged build #%d: the key is then released to it.\n  New build:   %s\n%s",
			*req.PendingID, describeProfile(held[0]), currentBuilds(cur.Raw))
		if w := trustChange(cur.Raw, held[0]); w != "" {
			change += "\n" + w
		}
		return target, change, nil
	case vault.BindDeleteAfter:
		if req.SuccessorHandle == "" || req.SuccessorHandle == req.Handle {
			return "", "", errors.New("the request names no successor other than the key itself")
		}
		if req.NewPolicy != nil || req.PendingID != nil {
			return "", "", errors.New("a delete_after request names only its successor")
		}
		if err := refuseHidden(req.SuccessorHandle, ""); err != nil {
			return "", "", err
		}
		held, err := r.Successor(req.SuccessorHandle)
		if err != nil {
			return "", "", err
		}
		owner, err := policyOwner(cur.Raw)
		if err != nil {
			return "", "", err
		}
		n := 0
		for _, p := range held {
			if p == nil {
				continue
			}
			n++
			so, err := policyOwner(p)
			if err != nil {
				return "", "", fmt.Errorf("the successor's policy: %w", err)
			}
			if !jsonEqual(so, owner) {
				return "", "", errors.New("the successor has another owner than this key: refused")
			}
		}
		if n == 0 {
			return "", "", fmt.Errorf("no vault holds the successor %s: refused", req.SuccessorHandle)
		}
		if target, err = vault.DeleteAfterTarget(req.SuccessorHandle, "-"); err != nil {
			return "", "", err
		}
		return target, fmt.Sprintf("DELETE the key, now that %s (held by %d of %d vaults, same owner) replaces it. Its material is destroyed on every vault; this cannot be undone.",
			req.SuccessorHandle, n, len(held)), nil
	}
	return "", "", fmt.Errorf("approving %q with a security key is not supported by this CLI", req.Op)
}

func policyOwner(policy json.RawMessage) (any, error) {
	var p struct {
		Principals struct {
			Owner any `json:"owner"`
		} `json:"principals"`
	}
	if err := json.Unmarshal(policy, &p); err != nil || p.Principals.Owner == nil {
		return nil, errors.New("the key's policy names no owner")
	}
	return p.Principals.Owner, nil
}

// describeProfile says what a build is: its measurements, the OIDs it must
// carry, and the machines it may run on. Its values come from whoever staged
// it, so the whole is one line with nothing hidden.
func describeProfile(p vault.AttestationProfile) string {
	var ms []string
	for _, m := range p.Measurements {
		switch {
		case m.Tdx != nil:
			ms = append(ms, fmt.Sprintf("TDX MRTD %s, RTMR1 %s, RTMR2 %s", m.Tdx.Mrtd, m.Tdx.Rtmr1, m.Tdx.Rtmr2))
		case m.Mrenclave != "":
			ms = append(ms, "SGX MRENCLAVE "+m.Mrenclave)
		}
	}
	s := strings.Join(ms, "; ")
	if s == "" {
		s = "no measurement"
	}
	for _, o := range p.RequiredOIDs {
		name := o.OID
		switch o.OID {
		case "1.3.6.1.4.1.65230.4.2":
			name = "container image digest"
		case "1.3.6.1.4.1.65230.4.1":
			name = "container workload id"
		case "1.3.6.1.4.1.65230.3.2":
			name = "WebAssembly code digest"
		case "1.3.6.1.4.1.65230.3.6":
			name = "WebAssembly app id"
		}
		s += "; " + name + " " + o.Value
	}
	// The servers vouch for the quote, so they decide what the key is
	// released to as much as the measurements do: always show them.
	var servers []string
	for _, a := range p.AttestationServers {
		v := a.URL
		if a.PinnedSPKISHA256Hex != "" {
			v += " (pinned " + a.PinnedSPKISHA256Hex + ")"
		}
		servers = append(servers, v)
	}
	if len(servers) == 0 {
		s += "; no attestation server"
	} else {
		s += "; attested by " + strings.Join(servers, ", ")
	}
	switch {
	case p.AcceptableTCBStatuses == nil:
		s += "; no TCB status check"
	case len(p.AcceptableTCBStatuses) == 0:
		s += "; TCB up to date only"
	default:
		s += "; TCB up to date or " + strings.Join(p.AcceptableTCBStatuses, ", ")
	}
	if len(p.AllowedPlatformIDs) == 0 {
		s += "; on any machine"
	} else {
		s += "; only on machines " + strings.Join(p.AllowedPlatformIDs, ", ")
	}
	return output.VisibleLine(s)
}

// currentBuilds lists the builds a key is released to today.
func currentBuilds(policy json.RawMessage) string {
	var lines []string
	for _, b := range acceptedBuilds(policy) {
		lines = append(lines, "  Today:       "+b)
	}
	return strings.Join(lines, "\n")
}

// acceptedBuilds describes each build a key is released to, one line each.
// What cannot be read is said so, never passed off as no build.
func acceptedBuilds(policy json.RawMessage) []string {
	var p struct {
		Principals *struct {
			Tees []struct {
				Tee *vault.AttestationProfile `json:"Tee"`
			} `json:"tees"`
		} `json:"principals"`
	}
	if json.Unmarshal(policy, &p) != nil || p.Principals == nil {
		return []string{"the policy's builds cannot be read"}
	}
	if len(p.Principals.Tees) == 0 {
		return []string{"no build"}
	}
	var lines []string
	for _, t := range p.Principals.Tees {
		if t.Tee == nil {
			lines = append(lines, "a build that cannot be read")
			continue
		}
		lines = append(lines, describeProfile(*t.Tee))
	}
	return lines
}

// trustChange warns when a staged build names attestation servers or TCB
// statuses that no build the key is released to today names: a promote of it
// changes who vouches for the quote, not only which code runs.
func trustChange(policy json.RawMessage, staged vault.AttestationProfile) string {
	var p struct {
		Principals struct {
			Tees []struct {
				Tee *vault.AttestationProfile `json:"Tee"`
			} `json:"tees"`
		} `json:"principals"`
	}
	if json.Unmarshal(policy, &p) != nil || len(p.Principals.Tees) == 0 {
		return ""
	}
	sv, _ := json.Marshal(staged.AttestationServers)
	tcb, _ := json.Marshal(staged.AcceptableTCBStatuses)
	for _, t := range p.Principals.Tees {
		if t.Tee == nil {
			continue
		}
		s, _ := json.Marshal(t.Tee.AttestationServers)
		c, _ := json.Marshal(t.Tee.AcceptableTCBStatuses)
		if string(s) == string(sv) && string(c) == string(tcb) {
			return ""
		}
	}
	return "  WARNING:     this build is checked by other attestation servers or TCB rules than any build the key reaches today. Approve only if you meant to change who vouches for the key's enclaves."
}
