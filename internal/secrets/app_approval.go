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
	"strings"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// An app policy approval on the current approval text (wire formats §16): the
// text names no vaults, so no vault ever takes it, and the app's enclave
// rebuilds it from the document it is handed. privasys.id requires the
// document itself in begin (§16.5), so the card shows exactly what is signed.

// AppPolicyApproval is what the owner approves: one app's policy document.
type AppPolicyApproval struct {
	AppID    string
	Document []byte // exactly as signed and uploaded, never re-encoded
	Seq      uint64
	Audience string
	Context  approvalContext
}

// RequestAppPolicyApproval opens the approval at privasys.id, checks the
// binding it returns is this document's, shows the approval to the owner and
// returns the token once approved.
func RequestAppPolicyApproval(ctx context.Context, issuer, bearer string, a AppPolicyApproval, open BrowserOpener, out io.Writer) (string, error) {
	if a.AppID == "" || len(a.Document) == 0 || a.Seq == 0 {
		return "", errors.New("an app policy approval needs the app, its document and its seq")
	}
	handle := vault.AppPolicyHandle(a.AppID)
	target := vault.AppPolicyTarget(a.Document)
	issuer = strings.TrimRight(issuer, "/")
	begin := map[string]interface{}{
		"binding_version": 2,
		"operation":       string(vault.BindAppPolicy),
		"handle":          handle,
		"target":          target,
		"policy_version":  a.Seq,
		"members":         []string{},
		"document":        string(a.Document),
		"ttl_seconds":     singleBeginTTL,
		"context":         a.Context,
	}
	if a.Audience != "" {
		begin["audience"] = a.Audience
	}
	body, err := json.Marshal(begin)
	if err != nil {
		return "", err
	}
	answer, err := postBearer(ctx, issuer+"/fido2/vault-approval/begin", bearer, body)
	if err != nil {
		return "", fmt.Errorf("approval begin: %w", err)
	}
	b, vaultOp, err := verifyAppPolicyAnswer(handle, target, a.Seq, answer, time.Now())
	if err != nil {
		return "", fmt.Errorf("refusing the approval: %w", err)
	}
	summary := map[string]string{"operation": string(vault.BindAppPolicy), "handle": handle, "target": target}
	tok, err := awaitApproval(ctx, issuer, bearer, string(vault.BindAppPolicy), answer, summary, a.Context, open, out)
	if err != nil {
		return "", err
	}
	claims, err := tokenClaims(tok)
	if err != nil {
		return "", fmt.Errorf("the approval token: %w", err)
	}
	if claims.VaultOp != vaultOp || claims.Nonce != b.Nonce || claims.Exp != b.Exp {
		return "", errors.New("the approval token does not bind the document that was approved")
	}
	return tok, nil
}

// verifyAppPolicyAnswer checks privasys.id bound exactly this document: no
// vaults, this app's handle, the document's digest and seq, an owner as
// approver, a fresh nonce and expiry, and the vault_op and challenge being the
// hash of that text.
func verifyAppPolicyAnswer(handle, target string, seq uint64, answer []byte, now time.Time) (vault.AppBinding, string, error) {
	var ans approvalV2Answer
	if err := json.Unmarshal(answer, &ans); err != nil {
		return vault.AppBinding{}, "", errors.New("unreadable answer")
	}
	got := ans.Binding
	if len(got.Members) != 0 {
		return vault.AppBinding{}, "", errors.New("an app policy approval names no vaults")
	}
	if got.Op != string(vault.BindAppPolicy) || got.Handle != handle || got.Target != target || got.PolicyVersion != seq {
		return vault.AppBinding{}, "", errors.New("the binding is for another document than the one asked for")
	}
	if !strings.HasPrefix(got.Approver, "oidc:0:") || len(got.Approver) == len("oidc:0:") {
		return vault.AppBinding{}, "", errors.New("the binding's approver is not an owner")
	}
	if got.HolderHead != "-" {
		return vault.AppBinding{}, "", errors.New("an owner's approval names a holder record")
	}
	if n, err := base64.RawURLEncoding.DecodeString(got.Nonce); err != nil || len(n) != 16 {
		return vault.AppBinding{}, "", errors.New("the nonce is not 16 bytes, base64url")
	}
	if got.Exp <= now.Unix() || got.Exp > now.Unix()+600 {
		return vault.AppBinding{}, "", errors.New("the binding's expiry is out of range")
	}
	b := vault.AppBinding{Op: vault.BindAppPolicy, Handle: handle, Target: target, PolicyVersion: seq,
		Approver: got.Approver, HolderHead: got.HolderHead, Nonce: got.Nonce, Exp: got.Exp}
	vaultOp, err := b.VaultOp()
	if err != nil {
		return vault.AppBinding{}, "", err
	}
	if ans.VaultOp != vaultOp {
		return vault.AppBinding{}, "", errors.New("the vault_op does not match the document")
	}
	if strings.TrimRight(ans.PublicKey.Challenge, "=") != vaultOp {
		return vault.AppBinding{}, "", errors.New("the challenge is not the document's vault_op")
	}
	return b, vaultOp, nil
}
