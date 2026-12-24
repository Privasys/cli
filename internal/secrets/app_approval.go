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
	b, vaultOp, err := checkAppPolicyBinding(handle, target, seq, ans.Binding, ans.VaultOp, now)
	if err != nil {
		return vault.AppBinding{}, "", err
	}
	if strings.TrimRight(ans.PublicKey.Challenge, "=") != vaultOp {
		return vault.AppBinding{}, "", errors.New("the challenge is not the document's vault_op")
	}
	return b, vaultOp, nil
}

// checkAppPolicyBinding checks one binding privasys.id returned for an app
// policy, in a single approval or a batch entry.
func checkAppPolicyBinding(handle, target string, seq uint64, got bindingAnswer, gotVaultOp string, now time.Time) (vault.AppBinding, string, error) {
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
	if gotVaultOp != vaultOp {
		return vault.AppBinding{}, "", errors.New("the vault_op does not match the document")
	}
	return b, vaultOp, nil
}

// appPolicyBatchMaxDocumentBytes is privasys.id's cap on the documents of one
// batch (wire formats §16.6).
const appPolicyBatchMaxDocumentBytes = 1 << 20

// ContextCurrentDocument is the context key of an app policy approval that
// carries the document in force, as JSON text, for the wallet to show what
// the new one removes or adds. Display only, bound by nothing.
const ContextCurrentDocument = "current_document"

// MaxCurrentDocumentBytes is the largest current_document carried; a larger
// one is left out, as the identity provider would drop it.
const MaxCurrentDocumentBytes = 64 << 10

// BeginAppPolicyBatch opens one approval for several apps' policies (wire
// formats §16.6): each entry its own text with no vaults and its own document,
// never beside a vault operation. Every entry's token is issued for audience.
// The result is shown and collected with ShowBatch and CollectBatchTokens.
func BeginAppPolicyBatch(ctx context.Context, issuer, bearer, label, audience string, apps []AppPolicyApproval) (*Batch, error) {
	if len(apps) == 0 || len(apps) > MaxBatchEntries {
		return nil, fmt.Errorf("a batch holds 1 to %d app policies", MaxBatchEntries)
	}
	total := 0
	seen := map[string]bool{}
	entries := make([]map[string]interface{}, 0, len(apps))
	for _, a := range apps {
		if a.AppID == "" || len(a.Document) == 0 || a.Seq == 0 {
			return nil, errors.New("an app policy approval needs the app, its document and its seq")
		}
		h := vault.AppPolicyHandle(a.AppID)
		if seen[h] {
			return nil, fmt.Errorf("%s is in the batch twice", h)
		}
		seen[h] = true
		total += len(a.Document)
	}
	if total > appPolicyBatchMaxDocumentBytes {
		return nil, fmt.Errorf("the documents of one batch total at most %d bytes", appPolicyBatchMaxDocumentBytes)
	}
	contexts := batchContexts(apps, total)
	for i, a := range apps {
		h := vault.AppPolicyHandle(a.AppID)
		actx := contexts[i]
		entries = append(entries, map[string]interface{}{
			"operation":      string(vault.BindAppPolicy),
			"handle":         h,
			"target":         vault.AppPolicyTarget(a.Document),
			"policy_version": a.Seq,
			"members":        []string{},
			"document":       string(a.Document),
			"context":        actx,
		})
	}
	begin := map[string]interface{}{
		"binding_version": 2,
		"label":           label,
		"ttl_seconds":     batchTTLSeconds,
		"entries":         entries,
	}
	if audience != "" {
		begin["audience"] = audience
	}
	body, err := json.Marshal(begin)
	if err != nil {
		return nil, err
	}
	data, err := postBatchBegin(ctx, issuer, bearer, body)
	if err != nil {
		return nil, err
	}
	b, err := verifyAppPolicyBatch(label, apps, data, time.Now())
	if err != nil {
		return nil, fmt.Errorf("refusing the batch: %w", err)
	}
	return b, nil
}

// verifyAppPolicyBatch checks every entry binds exactly its document, all
// share the batch's expiry, and the batch id and challenge cover those entries.
func verifyAppPolicyBatch(label string, apps []AppPolicyApproval, answer []byte, now time.Time) (*Batch, error) {
	var ans batchV2Answer
	if err := json.Unmarshal(answer, &ans); err != nil {
		return nil, errors.New("unreadable answer")
	}
	if len(ans.Entries) != len(apps) {
		return nil, fmt.Errorf("the server returned %d operations, %d were requested", len(ans.Entries), len(apps))
	}
	asked := make(map[string]AppPolicyApproval, len(apps))
	for _, a := range apps {
		asked[vault.AppPolicyHandle(a.AppID)] = a
	}
	out := &Batch{ID: ans.BatchID, Label: label, Exp: ans.Exp,
		PushRegistered: ans.PushRegistered, Deeplink: ans.ApprovalDeeplink}
	for i, e := range ans.Entries {
		a, ok := asked[e.Handle]
		if !ok || e.Operation != string(vault.BindAppPolicy) {
			return nil, fmt.Errorf("entry %d is %s %s, which was not asked or is listed twice", i, e.Operation, e.Handle)
		}
		delete(asked, e.Handle)
		if e.Binding.Exp != ans.Exp {
			return nil, fmt.Errorf("%s expires at another time than the batch", e.Handle)
		}
		target := vault.AppPolicyTarget(a.Document)
		b, vaultOp, err := checkAppPolicyBinding(e.Handle, target, a.Seq, e.Binding, e.VaultOp, now)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Handle, err)
		}
		out.Entries = append(out.Entries, BatchEntry{Operation: e.Operation, Handle: e.Handle,
			MeasurementDigest: target, PolicyVersion: a.Seq, Nonce: b.Nonce, VaultOp: vaultOp, Exp: b.Exp})
	}
	if ans.BatchID != computeBatchID(label, ans.Exp, out.Entries) {
		return nil, errors.New("the batch id does not match the list")
	}
	if strings.TrimRight(ans.PublicKey.Challenge, "=") != ans.BatchID {
		return nil, errors.New("the approval's challenge is not the batch id")
	}
	return out, nil
}

// batchContexts is each entry's context, the documents in force counted after
// the bound ones (total): one that would take the batch over the cap is left
// out of its entry, not the approval.
func batchContexts(apps []AppPolicyApproval, total int) []approvalContext {
	out := make([]approvalContext, len(apps))
	for i, a := range apps {
		out[i] = a.Context
		if cur, ok := a.Context[ContextCurrentDocument]; ok {
			if total+len(cur) > appPolicyBatchMaxDocumentBytes {
				out[i] = withoutKey(a.Context, ContextCurrentDocument)
			} else {
				total += len(cur)
			}
		}
	}
	return out
}

// withoutKey is a copy of c without key.
func withoutKey(c approvalContext, key string) approvalContext {
	out := approvalContext{}
	for k, v := range c {
		if k != key {
			out[k] = v
		}
	}
	return out
}
