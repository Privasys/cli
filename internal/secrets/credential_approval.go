// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// Pinned security keys (wire formats §15.4, §15.5, §15.13): a key whose rule
// for an operation requires an Approvals condition from a manager slot
// holding a Credential needs, beside the owner's own approval, a security
// key's signature over the operation's binding text. In this first version
// the request and the proof travel as files:
//
//  1. the proposer's command, finding a credential slot with no proof,
//     writes an approval request and stops before anything is asked or sent;
//  2. the approver runs `privasys vault approve` on the request: their own
//     CLI rebuilds the text from the vaults themselves, prints it, and has the
//     security key sign it;
//  3. the proposer runs the same command again with --approval-proof <file>,
//     and the proof goes in binding.approvals.

// ApprovalRequestVersion names the request format (wire formats §15.13).
const ApprovalRequestVersion = "privasys-vault-approval-request/v1"

// credentialApprovalTTL is how long a request stays valid. The vaults refuse
// an approval whose expiry is more than 600 s ahead when it is used; a
// little less leaves room for clocks.
const credentialApprovalTTL = 540 * time.Second

// ApprovalRequest is what a proposer hands an approver. Nothing in it is
// trusted by the approver's CLI except where to find the vaults, the
// operation asked for, and the nonce and expiry: the members, the policy
// version, the policies' digests and the target are read from the vaults or
// computed again.
type ApprovalRequest struct {
	Version           string   `json:"version"`
	Endpoints         []string `json:"endpoints"`
	MRENCLAVE         string   `json:"mrenclave"`
	AttestationServer string   `json:"attestation_server"`
	// Audience is the aud of the sign-in token the approver's CLI reads the
	// key's policy with; empty means the CLI's current platform.
	Audience  string          `json:"audience,omitempty"`
	Handle    string          `json:"handle"`
	Op        vault.BindingOp `json:"op"`
	NewPolicy json.RawMessage `json:"new_policy,omitempty"`
	// PendingID is a promote's staged profile, as the vaults number it: the
	// approver reads the profile from every vault and computes the target.
	PendingID *uint32 `json:"pending_id,omitempty"`
	// SuccessorHandle is a delete_after's successor: the approver checks it
	// on the vaults and computes the target from it.
	SuccessorHandle string `json:"successor_handle,omitempty"`
	CredentialID    string `json:"credential_id"`
	Slot            uint32 `json:"slot"`
	Label           string `json:"label,omitempty"`
	Nonce           string `json:"nonce"`
	Exp             int64  `json:"exp"`
}

// CredentialSlot is a manager slot holding a pinned security key whose
// approval the key's rule for an operation requires.
type CredentialSlot struct {
	Slot       uint32
	Credential vault.CredentialPrincipal
}

// CredentialsFor returns the credential slots named by the Approvals
// conditions of the first rule granting op to the owner.
func CredentialsFor(policy json.RawMessage, op string) ([]CredentialSlot, error) {
	var p struct {
		Principals struct {
			Managers []map[string]json.RawMessage `json:"managers"`
		} `json:"principals"`
		Operations []struct {
			Ops        []string          `json:"ops"`
			Principals []json.RawMessage `json:"principals"`
			Requires   []map[string]struct {
				From []vault.PrincipalRef `json:"from"`
			} `json:"requires"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		return nil, fmt.Errorf("the key's policy: %w", err)
	}
	for _, r := range p.Operations {
		if !containsString(r.Ops, op) || !namesOwner(r.Principals) {
			continue
		}
		var out []CredentialSlot
		seen := map[uint32]bool{}
		for _, c := range r.Requires {
			a, ok := c["Approvals"]
			if !ok {
				continue
			}
			for _, ref := range a.From {
				if ref.Manager == nil {
					continue
				}
				slot := *ref.Manager
				if seen[slot] || int(slot) >= len(p.Principals.Managers) {
					continue
				}
				raw, ok := p.Principals.Managers[slot]["Credential"]
				if !ok {
					continue
				}
				var cp vault.CredentialPrincipal
				if err := json.Unmarshal(raw, &cp); err != nil || cp.CredentialID == "" {
					return nil, fmt.Errorf("manager %d: an unreadable credential", slot)
				}
				seen[slot] = true
				out = append(out, CredentialSlot{Slot: slot, Credential: cp})
			}
		}
		return out, nil
	}
	return nil, nil
}

type credentialProofsKey struct{}

// WithCredentialProofs returns a context carrying security-key approvals read
// from files (--approval-proof), for the operation the command makes.
func WithCredentialProofs(ctx context.Context, proofs []vault.ApprovalEntry) context.Context {
	return context.WithValue(ctx, credentialProofsKey{}, append([]vault.ApprovalEntry(nil), proofs...))
}

func credentialProofsFrom(ctx context.Context) []vault.ApprovalEntry {
	p, _ := ctx.Value(credentialProofsKey{}).([]vault.ApprovalEntry)
	return p
}

// ErrCredentialApprovalNeeded: the operation needs a security key's approval
// the command was not given; a request for it was written.
var ErrCredentialApprovalNeeded = errors.New("this operation needs a pinned security key's approval")

// CredentialText is the binding text a credential signs for an operation.
func CredentialText(members []string, op vault.BindingOp, handle, target string, policyVersion uint64, credentialID, nonce string, exp int64) (string, error) {
	return vault.BindingV2{Members: members, Op: op, Handle: handle, Target: target, PolicyVersion: policyVersion,
		Approver: vault.CredentialApprover(credentialID), Nonce: nonce, Exp: exp}.Text()
}

// credentialEntries returns the security-key proofs the key's rule for op
// requires, from the proofs the context carries, each checked against the
// text rebuilt here and the credential pinned in the policy. A slot with no
// valid proof gets a request, written to out, and the call fails before the
// owner is asked anything.
func credentialEntries(ctx context.Context, t KeyTarget, policy json.RawMessage, op vault.Operation, base ApprovalV2, out io.Writer) ([]vault.ApprovalEntry, error) {
	slots, err := CredentialsFor(policy, string(op))
	if err != nil || len(slots) == 0 {
		return nil, err
	}
	members := base.members()
	proofs := credentialProofsFrom(ctx)
	now := time.Now()
	var entries []vault.ApprovalEntry
	var missing []ApprovalRequest
	for _, s := range slots {
		var found *vault.ApprovalEntry
		var why error
		for i := range proofs {
			e := proofs[i]
			if e.Approver.Manager == nil || *e.Approver.Manager != s.Slot || e.Proof.Credential == nil {
				continue
			}
			if err := checkCredentialProof(s.Credential, *e.Proof.Credential, members, base, now); err != nil {
				why = err
				continue
			}
			found = &e
			break
		}
		if found != nil {
			entries = append(entries, *found)
			continue
		}
		if why != nil {
			fmt.Fprintf(out, "The approval given for security key %q (manager %d) does not fit this operation: %v\n", label(s.Credential), s.Slot, why)
		}
		req, err := newApprovalRequest(t, base, s, now)
		if err != nil {
			return nil, err
		}
		missing = append(missing, req)
	}
	if len(missing) > 0 {
		for _, r := range missing {
			b, _ := json.MarshalIndent(r, "", "  ")
			fmt.Fprintf(out, "\nApproval request for security key %q (manager %d), valid until %s. Give it to the key's holder, who runs\n  privasys vault approve <request-file> --out <proof-file>\nthen run this command again with --approval-proof <proof-file>:\n%s\n",
				r.Label, r.Slot, time.Unix(r.Exp, 0).UTC().Format(time.RFC3339), b)
		}
		return nil, fmt.Errorf("%w; nothing was asked or changed", ErrCredentialApprovalNeeded)
	}
	return entries, nil
}

func label(c vault.CredentialPrincipal) string {
	if c.Label != "" {
		return c.Label
	}
	if len(c.CredentialID) > 12 {
		return c.CredentialID[:12] + "…"
	}
	return c.CredentialID
}

// checkCredentialProof checks a proof against the operation as the vaults will
// see it: its text, its expiry, and the pinned key.
func checkCredentialProof(c vault.CredentialPrincipal, p vault.CredentialProof, members []string, base ApprovalV2, now time.Time) error {
	if p.CredentialID != c.CredentialID {
		return errors.New("it is another credential's")
	}
	if p.Exp <= now.Unix() {
		return errors.New("it has expired")
	}
	if p.Exp > now.Unix()+600 {
		return errors.New("its expiry is more than 600 s ahead")
	}
	if n, err := base64.RawURLEncoding.DecodeString(p.Nonce); err != nil || len(n) != 16 {
		return errors.New("its nonce is not 16 bytes")
	}
	text, err := CredentialText(members, base.Operation, base.Handle, base.Target, base.PolicyVersion, c.CredentialID, p.Nonce, p.Exp)
	if err != nil {
		return err
	}
	return vault.VerifyCredentialAssertion(c, vault.CredentialAssertion{AuthenticatorData: p.AuthenticatorData, Signature: p.Signature}, text)
}

func newApprovalRequest(t KeyTarget, base ApprovalV2, s CredentialSlot, now time.Time) (ApprovalRequest, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return ApprovalRequest{}, err
	}
	r := ApprovalRequest{
		Version: ApprovalRequestVersion, Endpoints: t.Endpoints, MRENCLAVE: t.MRENCLAVE, AttestationServer: t.AttServer,
		Audience: base.Audience, Handle: base.Handle, Op: base.Operation, CredentialID: s.Credential.CredentialID,
		Slot: s.Slot, Label: label(s.Credential), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Exp: now.Add(credentialApprovalTTL).Unix(),
	}
	switch base.Operation {
	case vault.BindDelete, vault.BindExport:
	case vault.BindUpdatePolicyFrom:
		r.NewPolicy = base.NewPolicy
	case vault.BindPromote:
		if base.PendingID == 0 {
			return ApprovalRequest{}, errors.New("a promote approved with a security key needs the staged profile's id")
		}
		id := base.PendingID
		r.PendingID = &id
	case vault.BindDeleteAfter:
		if base.SuccessorHandle == "" {
			return ApprovalRequest{}, errors.New("a delete_after approved with a security key needs its successor")
		}
		r.SuccessorHandle = base.SuccessorHandle
	default:
		return ApprovalRequest{}, fmt.Errorf("a security key's approval of %s is not supported by this CLI yet", base.Operation)
	}
	return r, nil
}

// ReadApprovalProof reads a proof file written by `privasys vault approve`.
func ReadApprovalProof(data []byte) (vault.ApprovalEntry, error) {
	var e vault.ApprovalEntry
	if err := json.Unmarshal(data, &e); err != nil {
		return vault.ApprovalEntry{}, fmt.Errorf("an unreadable approval proof: %w", err)
	}
	if e.Proof.Credential == nil || e.Approver.Manager == nil {
		return vault.ApprovalEntry{}, errors.New("the file is not a security key's approval of a manager slot")
	}
	return e, nil
}

// CredentialApprovals returns the security-key proofs the key's rule for op
// requires (see credentialEntries), reading the key's policy at its vaults.
// Call it before asking the owner for anything: a missing proof stops the
// command with a request written to out.
func CredentialApprovals(ctx context.Context, t KeyTarget, op vault.Operation, base ApprovalV2, out io.Writer) ([]vault.ApprovalEntry, error) {
	verify, err := verifyPolicy(t.MRENCLAVE, t.AttServer, t.AttToken)
	if err != nil {
		return nil, err
	}
	var policy json.RawMessage
	for _, ep := range t.Endpoints {
		c, err := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(t.Bearer)})
		if err != nil {
			continue
		}
		raw, _, err := c.GetPolicyRaw(ctx, t.Handle)
		c.Close()
		if err == nil {
			policy = raw
			break
		}
	}
	if policy == nil {
		return nil, fmt.Errorf("%w (%s)", ErrPolicyUnreadable, t.Handle)
	}
	return credentialEntries(ctx, t, policy, op, base, out)
}
