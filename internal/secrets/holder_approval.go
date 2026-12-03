// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/idphttp"
)

// Pinned wallet holders (wire formats §13): a key whose rule for an operation
// requires an Approvals condition from a manager slot holding a Holder needs,
// beside the owner's own approval, a proof signed by one of the holder's
// phones. Before asking for it the CLI:
//
//  1. reads the holder's record from privasys.id's mailbox (the wallet leaves
//     it there after every change),
//  2. puts it on every vault of the operation (statements a vault refuses are
//     reported, not fatal),
//  3. reads each vault's head: they must agree, or the vaults are out of step
//     and nothing is asked,
//  4. asks privasys.id for the holder's approval at that head, which the
//     owner's phone signs, and
//  5. sends the proof in binding.approvals (§13.3).

// HolderSlot is a manager slot whose holder must approve an operation.
type HolderSlot struct {
	Slot     uint32
	HolderID string
}

// HoldersFor returns the holder slots the key's rule for op requires of its
// owner: the first rule granting op to the owner, and for each of its
// Approvals conditions the first min_distinct slots. None for a rule without
// Approvals.
func HoldersFor(policy json.RawMessage, op string) ([]HolderSlot, error) {
	var p struct {
		Principals struct {
			Managers []map[string]json.RawMessage `json:"managers"`
		} `json:"principals"`
		Operations []struct {
			Ops        []string          `json:"ops"`
			Principals []json.RawMessage `json:"principals"`
			Requires   []map[string]struct {
				From        []vault.PrincipalRef `json:"from"`
				MinDistinct uint32               `json:"min_distinct"`
			} `json:"requires"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		return nil, fmt.Errorf("the key's policy: %w", err)
	}
	holderAt := func(i uint32) (string, bool) {
		if int(i) >= len(p.Principals.Managers) {
			return "", false
		}
		raw, ok := p.Principals.Managers[i]["Holder"]
		if !ok {
			return "", false
		}
		var h struct {
			HolderID string `json:"holder_id"`
		}
		if json.Unmarshal(raw, &h) != nil || h.HolderID == "" {
			return "", false
		}
		return h.HolderID, true
	}
	for _, r := range p.Operations {
		if !containsString(r.Ops, op) || !namesOwner(r.Principals) {
			continue
		}
		var out []HolderSlot
		seen := map[uint32]bool{}
		for _, c := range r.Requires {
			a, ok := c["Approvals"]
			if !ok {
				continue
			}
			n := uint32(0)
			for _, ref := range a.From {
				// The owner (a Relayed proof) and auditors approve elsewhere.
				if ref.Manager == nil || n >= a.MinDistinct {
					continue
				}
				slot := *ref.Manager
				// A pinned security key approves through its own flow
				// (CredentialApprovals), not through a holder's phone.
				if int(slot) < len(p.Principals.Managers) {
					if _, isCredential := p.Principals.Managers[slot]["Credential"]; isCredential {
						continue
					}
				}
				// A person at a provider would approve with their own relayed
				// token, which this CLI cannot ask another person for.
				if int(slot) < len(p.Principals.Managers) {
					if _, isOidc := p.Principals.Managers[slot]["Oidc"]; isOidc {
						return nil, fmt.Errorf("the rule for %s needs the approval of manager %d, a person at a provider, which this CLI cannot ask for: they approve through their own provider", op, slot)
					}
				}
				id, ok := holderAt(slot)
				if !ok {
					return nil, fmt.Errorf("the rule for %s names manager %d as a holder, but it holds none", op, slot)
				}
				if !seen[slot] {
					out = append(out, HolderSlot{Slot: slot, HolderID: id})
					seen[slot] = true
				}
				n++
			}
		}
		return out, nil
	}
	return nil, nil
}

func namesOwner(principals []json.RawMessage) bool {
	for _, p := range principals {
		if strings.TrimSpace(string(p)) == `"Owner"` {
			return true
		}
	}
	return false
}

// FetchHolderRecord reads a holder's record from privasys.id's mailbox, with
// the owner's platform token. None (nil, nil) when the mailbox has none.
func FetchHolderRecord(ctx context.Context, issuer, bearer, holderID string) ([]vault.SignedStatement, error) {
	u := strings.TrimRight(issuer, "/") + "/recovery/holder-record?holder_id=" + url.QueryEscape(holderID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := idphttp.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read the holder record: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read the holder record -> %d: %s", resp.StatusCode, data)
	}
	var out struct {
		HolderID   string                  `json:"holder_id"`
		Statements []vault.SignedStatement `json:"statements"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.HolderID != holderID {
		return nil, errors.New("read the holder record: an unreadable answer")
	}
	return out.Statements, nil
}

// syncHolder puts statements on every vault and returns the head they all
// hold. The record goes in one call first, so a vault holding none of it takes
// it as history; a vault refusing it then gets the statements one by one, and
// those it refuses are reported, not fatal. Vaults with different heads are out
// of step: an error.
func syncHolder(ctx context.Context, clients map[string]*vault.Client, holderID string, statements []vault.SignedStatement, out io.Writer) (string, error) {
	head := ""
	for ep, c := range clients {
		if len(statements) > 0 {
			if _, err := c.PutHolderStatements(ctx, holderID, statements); err != nil {
				for _, s := range statements {
					if _, err := c.PutHolderStatements(ctx, holderID, []vault.SignedStatement{s}); err != nil {
						fmt.Fprintf(out, "%s refused a statement of holder %s…: %s\n", ep, output.Cell(holderID[:12]), output.Clean(err.Error()))
					}
				}
			}
		}
		r, err := c.GetHolderRecord(ctx, holderID)
		if err != nil {
			return "", fmt.Errorf("%s: read holder %s…: %w", ep, holderID[:12], err)
		}
		if r.Head == "" {
			return "", fmt.Errorf("%s holds no record for holder %s…: the holder's record is needed first", ep, holderID[:12])
		}
		if head == "" {
			head = r.Head
		} else if r.Head != head {
			return "", fmt.Errorf("the vaults hold different records for holder %s… (out of step); nothing was asked", holderID[:12])
		}
	}
	return head, nil
}

// HolderApprovals returns the phone proofs the key's rule for op requires, as
// binding.approvals entries, asking each holder through approve (the same
// approver that asks the owner: RequestApprovalV2 returns a holder's proof
// when HolderID is set). base is the operation's approval (operation, handle,
// target, policy version, identities). fetch reads a holder's record from the
// mailbox; nil uses what the vaults hold already. None when the rule requires
// no holder.
func HolderApprovals(
	ctx context.Context,
	t KeyTarget,
	op vault.Operation,
	base ApprovalV2,
	approve func(context.Context, ApprovalV2) (string, error),
	fetch func(context.Context, string) ([]vault.SignedStatement, error),
	out io.Writer,
) ([]vault.ApprovalEntry, error) {
	verify, err := verifyPolicy(t.MRENCLAVE, t.AttServer, t.AttToken)
	if err != nil {
		return nil, err
	}
	clients := map[string]*vault.Client{}
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	var policy json.RawMessage
	for _, ep := range t.Endpoints {
		c, err := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(t.Bearer)})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ep, err)
		}
		clients[ep] = c
		if policy == nil {
			if raw, _, err := c.GetPolicyRaw(ctx, t.Handle); err == nil {
				policy = raw
			}
		}
	}
	if policy == nil {
		return nil, fmt.Errorf("%w (%s)", ErrPolicyUnreadable, t.Handle)
	}
	slots, err := HoldersFor(policy, string(op))
	if err != nil || len(slots) == 0 {
		return nil, err
	}
	if approve == nil {
		return nil, errors.New("this operation needs a pinned wallet holder's approval, which this command cannot ask for")
	}
	var entries []vault.ApprovalEntry
	for _, s := range slots {
		var statements []vault.SignedStatement
		if fetch != nil {
			if statements, err = fetch(ctx, s.HolderID); err != nil {
				return nil, err
			}
		}
		head, err := syncHolder(ctx, clients, s.HolderID, statements, out)
		if err != nil {
			return nil, err
		}
		a := base
		a.HolderID, a.HolderHead = s.HolderID, head
		raw, err := approve(ctx, a)
		if err != nil {
			return nil, err
		}
		var p vault.HolderProof
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			return nil, errors.New("the holder's approval: an unreadable proof")
		}
		if p.HolderHead != head || len(p.DeviceID) != 64 || p.Signature == "" {
			return nil, errors.New("the holder's approval is not for the head the vaults hold")
		}
		if n, err := base64.RawURLEncoding.DecodeString(p.Nonce); err != nil || len(n) != 16 {
			return nil, errors.New("the holder's approval has no 16-byte nonce")
		}
		slot := s.Slot
		entries = append(entries, vault.ApprovalEntry{
			Approver: vault.PrincipalRef{Manager: &slot},
			Proof:    vault.ApprovalProof{Holder: &p},
		})
	}
	return entries, nil
}
