// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Privasys/cli/internal/api"
)

// DraftDestroyed is what the owner states about one lost member of a group.
type DraftDestroyed struct {
	Endpoint string // the lost member, as the directory names it
	Evidence string
	Withdraw bool // a withdrawal of an earlier mark, rather than a mark
	Now      time.Time
	// Destroyed are the group's members (NormEndpoint form) the owner's
	// verified marks already state destroyed. Read only for a retired group.
	Destroyed map[string]bool
}

// DraftDestroyedStatement builds a statement's exact bytes from the group as
// the directory lists it: the member must be one of its lost members, and the
// members it keeps are its members that are not lost. The member id is
// "unknown": the control plane keeps no ids, and one is never rebuilt from
// memory.
func DraftDestroyedStatement(d *api.VaultDirectory, in DraftDestroyed) ([]byte, error) {
	ep, err := NormEndpoint(in.Endpoint)
	if err != nil {
		return nil, err
	}
	var member *api.VaultMember
	for i, m := range d.Lost {
		if n, err := NormEndpoint(m.Endpoint); err == nil && n == ep {
			member = &d.Lost[i]
			break
		}
	}
	if member == nil {
		return nil, fmt.Errorf("%s is not a member of %s marked lost: only a lost member can be stated destroyed", ep, d.Name)
	}
	evidence := strings.TrimSpace(in.Evidence)
	if evidence == "" || strings.ContainsAny(evidence, "\r\n") {
		return nil, errors.New("the evidence must be one non-empty line")
	}
	// A group still in use keeps its live members, and must have one. A
	// retired group (deprecated, not active) is being taken apart: what it
	// keeps is every member not yet stated destroyed, lost or not, other than
	// this one, and that may be none.
	keep := d.Members
	if d.Retired() {
		keep = nil
		for _, m := range append(append([]api.VaultMember(nil), d.Members...), d.Lost...) {
			n, err := NormEndpoint(m.Endpoint)
			if err != nil {
				return nil, err
			}
			if n == ep || in.Destroyed[n] {
				continue
			}
			keep = append(keep, m)
		}
	} else if len(d.Members) == 0 {
		return nil, fmt.Errorf("%s has no member left that is not lost", d.Name)
	}
	name := func(m api.VaultMember) string {
		if strings.TrimSpace(m.Name) != "" {
			return m.Name
		}
		return m.Endpoint
	}
	st := destroyedStatement{
		V: 1, Type: destroyedType, GroupID: d.ID, GroupName: d.Name, MemberID: memberIDUnknown,
		MemberName: name(*member), Endpoint: member.Endpoint, Evidence: evidence, StatedAt: in.Now.Unix(),
	}
	if in.Withdraw {
		st.Type = withdrawnType
	}
	st.Remaining = make([]remainingMember, 0, len(keep))
	for _, m := range keep {
		st.Remaining = append(st.Remaining, remainingMember{Name: name(m), Endpoint: m.Endpoint})
	}
	return json.Marshal(st)
}

// RequestDestroyedApproval asks the owner, by step-up, to approve a statement, checks
// privasys.id bound exactly it, and returns the token once approved.
func RequestDestroyedApproval(ctx context.Context, issuer, bearer, audience string, statement []byte, actx map[string]string, open BrowserOpener, out io.Writer) (string, error) {
	var st destroyedStatement
	if err := json.Unmarshal(statement, &st); err != nil {
		return "", fmt.Errorf("the statement: %w", err)
	}
	handle := "group:" + st.GroupID + ":member:" + strings.ToLower(st.MemberID)
	sum := sha256.Sum256(statement)
	target := hex.EncodeToString(sum[:])
	issuer = strings.TrimRight(issuer, "/")
	begin := map[string]interface{}{
		"binding_version": 2,
		"operation":       OpMemberDestroyed,
		"handle":          handle,
		"target":          target,
		"policy_version":  1,
		"members":         []string{},
		"document":        string(statement),
		"ttl_seconds":     singleBeginTTL,
		"context":         approvalContext(actx),
	}
	if audience != "" {
		begin["audience"] = audience
	}
	body, err := json.Marshal(begin)
	if err != nil {
		return "", err
	}
	answer, err := postBearer(ctx, issuer+"/fido2/vault-approval/begin", bearer, body)
	if err != nil {
		return "", fmt.Errorf("approval begin: %w", err)
	}
	b, vaultOp, err := checkDestroyedAnswer(st, handle, target, answer, time.Now())
	if err != nil {
		return "", fmt.Errorf("refusing the approval: %w", err)
	}
	summary := map[string]string{"operation": OpMemberDestroyed, "handle": handle, "target": target}
	tok, err := awaitApproval(ctx, issuer, bearer, OpMemberDestroyed, answer, summary, approvalContext(actx), open, out)
	if err != nil {
		return "", err
	}
	claims, err := tokenClaims(tok)
	if err != nil {
		return "", fmt.Errorf("the approval token: %w", err)
	}
	if claims.VaultOp != vaultOp || claims.Nonce != b.Nonce || claims.Exp != b.Exp {
		return "", errors.New("the approval token does not bind the statement that was approved")
	}
	return tok, nil
}

// checkDestroyedAnswer checks privasys.id bound exactly this statement: no
// vaults, its handle and digest, version 1, an owner as approver, a fresh
// nonce and expiry, and vault_op and the challenge being the text's hash.
func checkDestroyedAnswer(st destroyedStatement, handle, target string, answer []byte, now time.Time) (bindingAnswer, string, error) {
	var ans approvalV2Answer
	if err := json.Unmarshal(answer, &ans); err != nil {
		return bindingAnswer{}, "", errors.New("unreadable answer")
	}
	got := ans.Binding
	switch {
	case len(got.Members) != 0:
		return got, "", errors.New("a destroyed mark names no vaults")
	case got.Op != OpMemberDestroyed || got.Handle != handle || got.Target != target || got.PolicyVersion != 1:
		return got, "", errors.New("the binding is for another statement than the one asked for")
	case !strings.HasPrefix(got.Approver, "oidc:0:") || len(got.Approver) == len("oidc:0:"):
		return got, "", errors.New("the binding's approver is not an owner")
	case got.HolderHead != "-":
		return got, "", errors.New("an owner's approval names a holder record")
	case got.Exp <= now.Unix() || got.Exp > now.Unix()+600:
		return got, "", errors.New("the binding's expiry is out of range")
	}
	if n, err := base64.RawURLEncoding.DecodeString(got.Nonce); err != nil || len(n) != 16 {
		return got, "", errors.New("the nonce is not 16 bytes, base64url")
	}
	vaultOp, err := DestroyedBinding(st.GroupID, strings.ToLower(st.MemberID), target, got.Approver, got.Nonce, got.Exp)
	if err != nil {
		return got, "", err
	}
	if ans.VaultOp != vaultOp || strings.TrimRight(ans.PublicKey.Challenge, "=") != vaultOp {
		return got, "", errors.New("the vault_op does not match the statement")
	}
	return got, vaultOp, nil
}

// StatementKeepsNone reports whether a drafted statement names no remaining
// member.
func StatementKeepsNone(statement []byte) bool {
	var st destroyedStatement
	return json.Unmarshal(statement, &st) == nil && len(st.Remaining) == 0
}
