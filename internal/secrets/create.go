// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	cliratls "github.com/Privasys/cli/internal/ratls"
)

// verifyPolicy builds the RA-TLS verification policy for a vault dial from the
// constellation addressing (mrenclave pin + attestation server + token). The
// token goes to the Privasys attestation server only, whoever named another:
// a flag, or the vault directory.
func verifyPolicy(mrenclaveHex, attServer, attToken string) (*ratls.VerificationPolicy, error) {
	mre, err := hex.DecodeString(mrenclaveHex)
	if err != nil || len(mre) != 32 {
		return nil, fmt.Errorf("vault mrenclave must be 32 bytes of hex")
	}
	qv, err := cliratls.QuoteVerification(attServer, attToken)
	if err != nil {
		return nil, err
	}
	return &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: mre, QuoteVerification: qv}, nil
}

func vaultReg(ep string) vault.VaultRegistration {
	return vault.VaultRegistration{ID: ep, Endpoint: ep, Status: "static"}
}

// createWholeKeyOnVault creates a whole (not Shamir-split) key on ONE vault of
// the constellation — single-enclave custody (v1) for operational key types
// (signing / wrapping) whose ops run in-enclave. The platform mints the cnf-bound
// grant and never sees the material.
func createWholeKeyOnVault(ctx context.Context, p VaultCreateParams, material []byte) (*Result, error) {
	cert, cnf, err := generateClientCert(p.Sub)
	if err != nil {
		return nil, fmt.Errorf("client cert: %w", err)
	}
	grant, addr, err := p.MintGrant(ctx, cnf)
	if err != nil {
		return nil, err
	}
	if len(addr.Endpoints) == 0 {
		return nil, fmt.Errorf("the platform returned no vault endpoints")
	}
	verify, err := verifyPolicy(addr.MRENCLAVE, addr.AttServer, p.AttToken)
	if err != nil {
		return nil, err
	}
	ep := addr.Endpoints[0] // single-enclave: the first (deterministic) vault holds it
	opts := vault.DialOptions{ClientCert: cert, VaultPolicy: verify}
	if err := withCreateApproval(ctx, p, addr, grant, &opts); err != nil {
		return nil, err
	}
	if err := withOwnerToken(ctx, p, addr, &opts); err != nil {
		return nil, err
	}
	c, err := dialVault(ctx, vaultReg(ep), opts)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", ep, err)
	}
	defer c.Close()
	if _, err := c.CreateKey(ctx, addr.Handle, material, grant); err != nil {
		return nil, fmt.Errorf("create key on %s: %w", ep, err)
	}
	return &Result{
		Handle: addr.Handle, Created: 1, Total: 1, Threshold: 1,
		Exportable: p.Exportable, Thumbprint: cnf, Endpoint: ep,
	}, nil
}

// CreateSigningKeyInVault creates a managed P-256 signing key (single-enclave
// custody): the keypair is generated client-side, the whole PKCS#8 private key is
// created on one vault, and Sign happens in-enclave there.
func CreateSigningKeyInVault(ctx context.Context, p VaultCreateParams) (*Result, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate p256: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8: %w", err)
	}
	return createWholeKeyOnVault(ctx, p, pkcs8)
}

// CreateAesKeyInVault creates a managed AES-256-GCM wrapping key (single-enclave
// custody): 32 random bytes generated client-side, created whole on one vault;
// Wrap/Unwrap happen in-enclave there, the key never leaves.
func CreateAesKeyInVault(ctx context.Context, p VaultCreateParams) (*Result, error) {
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		return nil, fmt.Errorf("generate aes-256 key: %w", err)
	}
	return createWholeKeyOnVault(ctx, p, material)
}

// WrapInVault encrypts plaintext under an AES-256-GCM key in-enclave (the key
// never leaves), authenticating as the owner. Returns (ciphertext, iv). Tries
// each endpoint until the holder vault responds. iv is optional: nil lets the
// vault generate one (the default); a caller-supplied 12-byte IV serves callers
// whose protocol fixes the nonce (PKCS#11 CKM_AES_GCM) — the caller then owns
// nonce uniqueness per key.
func WrapInVault(ctx context.Context, p VaultOpParams, plaintext, aad, iv []byte) (ciphertext, gotIV []byte, vaultEp string, err error) {
	verify, verr := verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	if verr != nil {
		return nil, nil, "", verr
	}
	opts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	var lastErr error
	for _, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			lastErr = derr
			continue
		}
		ct, gotIV, werr := c.Wrap(ctx, p.Handle, plaintext, aad, iv)
		c.Close()
		if werr != nil {
			if strings.Contains(werr.Error(), "not found") {
				continue
			}
			lastErr = werr
			continue
		}
		return ct, gotIV, ep, nil
	}
	return nil, nil, "", fmt.Errorf("no vault could wrap with %q: %v", p.Handle, lastErr)
}

// DestroyKeyInVault deletes a key's material from the constellation,
// authenticating as the owner. It asks every endpoint (a Shamir secret lives on
// all; a single-enclave operational key on one), then reads the key back on
// every member: it succeeds only when at least one member deleted it (or holds
// its tombstone) and no member that answers still holds it. A key already
// deleted (a tombstone) is deleted again idempotently; a key no member holds is
// ErrKeyNotFound, never a silent success. Returns the endpoints the key was
// deleted from.
func DestroyKeyInVault(ctx context.Context, p VaultOpParams) (deletedOn []string, err error) {
	if len(p.Endpoints) == 0 {
		return nil, fmt.Errorf("delete %q: no vault endpoints to delete it on", p.Handle)
	}
	verify, verr := verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	if verr != nil {
		return nil, verr
	}
	// A key whose policy gates DeleteKey on a step-up is deleted with the
	// owner's binding v2 approval, the same token on every member. A key
	// whose policy no member returns (one already deleted, or held by none)
	// is asked to delete as the owner: the vaults refuse what needs an
	// approval, and the read-back below decides.
	tok := p.OwnerToken
	binding, ids, policyVersion, err := KeyApproval(ctx, KeyTarget{Handle: p.Handle, Endpoints: p.Endpoints,
		MRENCLAVE: p.MRENCLAVE, AttServer: p.AttServer, AttToken: p.AttToken, Bearer: p.OwnerToken}, vault.OpDeleteKey)
	if errors.Is(err, ErrPolicyUnreadable) {
		binding, err = 0, nil
	}
	if err != nil {
		return nil, err
	}
	// A rule that also requires a pinned security key: its proof must be in
	// hand before the owner is asked anything (wire formats §15.13).
	var keyApprovals []vault.ApprovalEntry
	var plan ConsentPlan
	if binding == 2 {
		target := KeyTarget{Handle: p.Handle, Endpoints: p.Endpoints, MRENCLAVE: p.MRENCLAVE,
			AttServer: p.AttServer, AttToken: p.AttToken, Bearer: p.OwnerToken}
		if plan, _, err = ReadConsentPlan(ctx, target, vault.OpDeleteKey); err != nil {
			return nil, err
		}
		base := ApprovalV2{Operation: vault.BindDelete, Handle: p.Handle, PolicyVersion: uint64(policyVersion), Identities: ids}
		if keyApprovals, err = CredentialApprovals(ctx, target, vault.OpDeleteKey, base, os.Stderr); err != nil {
			return nil, err
		}
	}
	// The owner's approval: the bearer of a step-up rule, or a Relayed proof
	// for an Approvals rule that names the owner (a key owned at a provider,
	// wire formats §15.12). A rule naming neither asks the owner for nothing
	// but the call, made with the owner's ordinary bearer.
	if plan.StepUp || plan.OwnerRelayed {
		if p.ApproveV2 == nil {
			return nil, fmt.Errorf("deleting %q needs the owner's approval in the Privasys Wallet", p.Handle)
		}
		a := ApprovalV2{Operation: vault.BindDelete, Handle: p.Handle, PolicyVersion: uint64(policyVersion), Identities: ids}
		if !plan.StepUp {
			a.IssuerIndex = plan.OwnerIndex
		}
		owner, err := p.ApproveV2(ctx, a)
		if err != nil {
			return nil, err
		}
		if plan.StepUp {
			tok = owner
		} else {
			keyApprovals = append(keyApprovals, OwnerRelayedEntry(owner))
		}
	}
	// A rule that also requires a pinned wallet holder: its phone's proof
	// goes with the delete (wire formats §13.3).
	dctx := ctx
	if binding == 2 {
		target := KeyTarget{Handle: p.Handle, Endpoints: p.Endpoints, MRENCLAVE: p.MRENCLAVE,
			AttServer: p.AttServer, AttToken: p.AttToken, Bearer: p.OwnerToken}
		base := ApprovalV2{Operation: vault.BindDelete, Handle: p.Handle, PolicyVersion: uint64(policyVersion), Identities: ids}
		entries, herr := HolderApprovals(ctx, target, vault.OpDeleteKey, base, p.ApproveV2, p.HolderRecord, os.Stderr)
		if herr != nil {
			return nil, herr
		}
		entries = append(entries, keyApprovals...)
		if len(entries) > 0 {
			dctx = vault.WithApprovals(ctx, entries)
		}
	}
	opts := vault.DialOptions{AuthToken: staticToken(tok), VaultPolicy: verify}
	if binding == 2 {
		opts.BindingMembers = memberIDs(ids)
	}
	members := make([]memberDelete, len(p.Endpoints))
	for i, ep := range p.Endpoints {
		members[i].Endpoint = ep
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			members[i].DelErr = derr
			continue
		}
		members[i].DelErr = c.DeleteKey(dctx, p.Handle)
		members[i].Asked = true
		c.Close()
	}
	// The read-back, as the owner: what each member holds now decides, not
	// what it answered (a vault answers "key not found" for a handle it does
	// not hold, which says nothing about the members that do).
	readOpts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	for i, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), readOpts)
		if derr != nil {
			members[i].ReadErr = derr
			continue
		}
		_, members[i].ReadErr = c.GetKeyInfo(ctx, p.Handle)
		members[i].Read = true
		c.Close()
	}
	return deleteVerdict(p.Handle, members)
}

// memberDelete is one member's answer to a delete, and what reading the key
// back on it afterwards showed.
type memberDelete struct {
	Endpoint string
	Asked    bool  // the delete reached the member (DelErr is its answer)
	DelErr   error // nil: the member deleted the key
	Read     bool  // the read-back reached the member (ReadErr is its answer)
	ReadErr  error // nil: the member still holds the key
}

// deleteVerdict decides a delete from every member's answer and read-back:
// success needs at least one member that deleted the key (or holds its
// tombstone) and every member reached on the read-back to show it gone.
func deleteVerdict(handle string, ms []memberDelete) ([]string, error) {
	var deleted, holding, unread []string
	var lastErr error
	for _, m := range ms {
		switch {
		case !m.Asked:
			lastErr = m.DelErr
		case m.DelErr == nil || vault.IsKeyDeleted(m.DelErr):
			deleted = append(deleted, m.Endpoint)
		case vaultSaysNotFound(m.DelErr):
			// This member never held it (or will not say): the read-back decides.
		default:
			lastErr = m.DelErr
		}
		switch {
		case !m.Read:
			unread = append(unread, m.Endpoint)
		case m.ReadErr == nil:
			holding = append(holding, m.Endpoint)
		default:
			if gone, _ := keyGone(m.ReadErr); !gone {
				unread = append(unread, m.Endpoint)
			}
		}
	}
	cause := ""
	if lastErr != nil {
		cause = " (" + lastErr.Error() + ")"
	}
	if len(holding) > 0 {
		return deleted, fmt.Errorf("%q was NOT deleted: %s still hold(s) it%s", handle, strings.Join(holding, ", "), cause)
	}
	if len(deleted) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("delete key material for %q: %v", handle, lastErr)
		}
		if len(unread) > 0 {
			return nil, fmt.Errorf("delete %q: no vault deleted it, and %s could not be read back", handle, strings.Join(unread, ", "))
		}
		return nil, fmt.Errorf("no vault holds %q: %w", handle, ErrKeyNotFound)
	}
	if len(unread) > 0 {
		return deleted, fmt.Errorf("%q was deleted on %s, but %s could not be read back to confirm it is gone there%s",
			handle, strings.Join(deleted, ", "), strings.Join(unread, ", "), cause)
	}
	return deleted, nil
}

// ReadAuditInVault reads a key's audit log (owner-authenticated; the owner is a
// policy principal). Tries each endpoint until the holder responds.
func ReadAuditInVault(ctx context.Context, p VaultOpParams, limit int) ([]AuditRecord, string, error) {
	verify, verr := verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	if verr != nil {
		return nil, "", verr
	}
	if limit <= 0 {
		limit = 256
	}
	opts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	var lastErr error
	for _, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			lastErr = derr
			continue
		}
		entries, _, aerr := c.ReadAuditLog(ctx, p.Handle, 0, uint32(limit))
		c.Close()
		if aerr != nil {
			if strings.Contains(aerr.Error(), "not found") {
				continue
			}
			lastErr = aerr
			continue
		}
		out := make([]AuditRecord, 0, len(entries))
		for _, e := range entries {
			out = append(out, AuditRecord{
				Seq: e.Seq, Ts: e.Ts, Op: e.Op, Caller: e.Caller,
				Decision: fmt.Sprintf("%v", e.Decision), Reason: e.Reason,
			})
		}
		return out, ep, nil
	}
	return nil, "", fmt.Errorf("no vault has audit for %q: %v", p.Handle, lastErr)
}

// UnwrapInVault decrypts ciphertext under an AES-256-GCM key in-enclave.
func UnwrapInVault(ctx context.Context, p VaultOpParams, ciphertext, iv, aad []byte) (plaintext []byte, vaultEp string, err error) {
	verify, verr := verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	if verr != nil {
		return nil, "", verr
	}
	opts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	var lastErr error
	for _, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			lastErr = derr
			continue
		}
		pt, uerr := c.Unwrap(ctx, p.Handle, ciphertext, iv, aad)
		c.Close()
		if uerr != nil {
			if strings.Contains(uerr.Error(), "not found") {
				continue
			}
			lastErr = uerr
			continue
		}
		return pt, ep, nil
	}
	return nil, "", fmt.Errorf("no vault could unwrap with %q: %v", p.Handle, lastErr)
}

// SignInVault produces an in-enclave ECDSA-P256-SHA256 signature, authenticating
// as the key owner (OIDC bearer). It tries each constellation endpoint until the
// holder vault signs (single-enclave: exactly one holds the key).
func SignInVault(ctx context.Context, p VaultOpParams, message []byte) (*SignResult, error) {
	verify, err := p.verify()
	if err != nil {
		return nil, err
	}
	opts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	var lastErr error
	for _, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			lastErr = derr
			continue
		}
		sig, alg, serr := c.Sign(ctx, p.Handle, message)
		c.Close()
		if serr != nil {
			if strings.Contains(serr.Error(), "not found") {
				continue // not the holder vault
			}
			lastErr = serr
			continue
		}
		return &SignResult{Signature: sig, Alg: alg, Vault: ep}, nil
	}
	return nil, noVaultCouldSign(p.Handle, lastErr)
}

// noVaultCouldSign reports a failed single-vault sign: the last vault error,
// or, when every vault answered that it does not hold the key, that.
func noVaultCouldSign(handle string, lastErr error) error {
	if lastErr == nil {
		return fmt.Errorf("key %q was not found on any vault of its constellation", handle)
	}
	return fmt.Errorf("no vault could sign %q: %v", handle, lastErr)
}

// SignPrehashInVault signs a 32-byte SHA-256 digest raw (ECDSA-P256, no re-hash)
// — for PKCS#11 CKM_ECDSA / TLS. Mirrors SignInVault but uses the prehash path.
func SignPrehashInVault(ctx context.Context, p VaultOpParams, digest []byte) (*SignResult, error) {
	verify, err := p.verify()
	if err != nil {
		return nil, err
	}
	opts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	var lastErr error
	for _, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			lastErr = derr
			continue
		}
		sig, alg, serr := c.SignPrehash(ctx, p.Handle, digest)
		c.Close()
		if serr != nil {
			if strings.Contains(serr.Error(), "not found") {
				continue // not the holder vault
			}
			lastErr = serr
			continue
		}
		return &SignResult{Signature: sig, Alg: alg, Vault: ep}, nil
	}
	return nil, noVaultCouldSign(p.Handle, lastErr)
}

// GetPublicKeyInVault returns a key's public half + type, trying each endpoint
// until the holder responds.
func GetPublicKeyInVault(ctx context.Context, p VaultOpParams) (*PublicKeyResult, error) {
	verify, err := verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	if err != nil {
		return nil, err
	}
	opts := vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify}
	var lastErr error
	var deletedBy error // a vault's answer that the key was deleted
	for _, ep := range p.Endpoints {
		c, derr := dialVault(ctx, vaultReg(ep), opts)
		if derr != nil {
			lastErr = derr
			continue
		}
		info, ierr := c.GetKeyInfo(ctx, p.Handle)
		c.Close()
		if ierr != nil {
			if gone, tombstone := keyGone(ierr); gone {
				if tombstone && deletedBy == nil {
					deletedBy = ierr
				}
				continue
			}
			lastErr = ierr
			continue
		}
		res := &PublicKeyResult{KeyType: string(info.KeyType), PublicKey: info.PublicKey, Vault: ep, PolicyVersion: info.PolicyVersion}
		if info.ExpiresAt > 0 {
			res.ExpiresAt = time.Unix(int64(info.ExpiresAt), 0).UTC().Format(time.RFC3339)
		}
		return res, nil
	}
	if lastErr == nil {
		if deletedBy != nil {
			return nil, deletedErr(p.Handle, deletedBy)
		}
		return nil, fmt.Errorf("no vault has key %q: %w", p.Handle, ErrKeyNotFound)
	}
	return nil, fmt.Errorf("no vault has key %q: %v", p.Handle, lastErr)
}

// Create mints a key-creation grant for the user and creates a Shamir-split,
// user-owned key across the vault constellation, presenting the holder-of-key
// leaf so the vault's cnf check passes. Returns once at least `Threshold`
// vaults have accepted a share.
func Create(ctx context.Context, p CreateParams) (*Result, error) {
	if err := checkSecretName(p.Handle); err != nil {
		return nil, err
	}
	if len(p.Endpoints) == 0 {
		return nil, fmt.Errorf("no vault endpoints configured")
	}
	if p.Threshold < 1 {
		p.Threshold = 2
	}
	if len(p.Secret) == 0 {
		return nil, fmt.Errorf("empty secret material")
	}

	// Vaults that answer the identity call run a binding v2 build, which
	// refuses a key whose owner operations ask for no approval.
	if _, ierr := ConstellationIdentities(ctx, p.Endpoints, p.MRENCLAVE, p.AttServer, p.AttToken); ierr == nil {
		p.bindingV2 = true
	}

	cert, cnf, err := generateClientCert(p.Sub)
	if err != nil {
		return nil, fmt.Errorf("client cert: %w", err)
	}
	grant, err := requestGrant(ctx, p, cnf)
	if err != nil {
		return nil, err
	}

	verify, err := verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	if err != nil {
		return nil, err
	}

	con, err := newStaticConstellation(ctx, p.Endpoints, vault.DialOptions{
		ClientCert:  cert,
		VaultPolicy: verify,
	})
	if err != nil {
		return nil, err
	}
	results, _, err := con.CreateKeyShares(ctx, p.Handle, p.Secret, p.Threshold, grant)
	if err != nil {
		return nil, fmt.Errorf("create key shares: %w", err)
	}

	created := 0
	var firstErr error
	for _, r := range results {
		if r.Success {
			created++
		} else if firstErr == nil && r.Err != nil {
			firstErr = r.Err
		}
	}
	res := &Result{
		Handle: p.Handle, Created: created, Total: len(results),
		Threshold: p.Threshold, Exportable: p.Exportable, Thumbprint: cnf,
	}
	if created < p.Threshold {
		return res, fmt.Errorf("only %d of %d vaults accepted the key (need %d): %v",
			created, len(results), p.Threshold, firstErr)
	}
	return res, nil
}

// CreateInVault creates a Shamir-split key in a user-facing vault. The platform
// authors the policy, catalogues the key, and mints a grant bound to the agent's
// holder-of-key leaf; this then creates the material directly on the
// constellation. The platform never sees the material.
func CreateInVault(ctx context.Context, p VaultCreateParams) (*Result, error) {
	if len(p.Secret) == 0 {
		return nil, fmt.Errorf("empty secret material")
	}
	cert, cnf, err := generateClientCert(p.Sub)
	if err != nil {
		return nil, fmt.Errorf("client cert: %w", err)
	}
	grant, addr, err := p.MintGrant(ctx, cnf)
	if err != nil {
		return nil, err
	}
	if len(addr.Endpoints) == 0 {
		return nil, fmt.Errorf("the platform returned no vault endpoints")
	}
	threshold := addr.Threshold
	if threshold < 1 {
		threshold = 2
	}
	verify, err := verifyPolicy(addr.MRENCLAVE, addr.AttServer, p.AttToken)
	if err != nil {
		return nil, err
	}
	opts := vault.DialOptions{ClientCert: cert, VaultPolicy: verify}
	if err := withCreateApproval(ctx, p, addr, grant, &opts); err != nil {
		return nil, err
	}
	if err := withOwnerToken(ctx, p, addr, &opts); err != nil {
		return nil, err
	}
	con, err := newStaticConstellation(ctx, addr.Endpoints, opts)
	if err != nil {
		return nil, err
	}
	results, _, err := con.CreateKeyShares(ctx, addr.Handle, p.Secret, threshold, grant)
	if err != nil {
		return nil, fmt.Errorf("create key shares: %w", err)
	}
	created := 0
	var firstErr error
	for _, r := range results {
		if r.Success {
			created++
		} else if firstErr == nil && r.Err != nil {
			firstErr = r.Err
		}
	}
	res := &Result{
		Handle: addr.Handle, Created: created, Total: len(results),
		Threshold: threshold, Exportable: p.Exportable, Thumbprint: cnf,
	}
	if created < threshold {
		return res, fmt.Errorf("only %d of %d vaults accepted the key (need %d): %v",
			created, len(results), threshold, firstErr)
	}
	return res, nil
}

// verify is the RA-TLS policy for an operation on an existing key: the
// caller's own attestation server when they named one, Privasys's otherwise.
func (p VaultOpParams) verify() (*ratls.VerificationPolicy, error) {
	if !p.OwnAttServer {
		return verifyPolicy(p.MRENCLAVE, p.AttServer, p.AttToken)
	}
	mre, err := hex.DecodeString(p.MRENCLAVE)
	if err != nil || len(mre) != 32 {
		return nil, fmt.Errorf("vault mrenclave must be 32 bytes of hex")
	}
	qv, err := cliratls.OwnQuoteVerification(p.AttServer, p.AttToken)
	if err != nil {
		return nil, err
	}
	return &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: mre, QuoteVerification: qv}, nil
}

// KeyPolicyRaw reads a key's policy from the first of p's vaults that holds
// it, as the owner.
func KeyPolicyRaw(ctx context.Context, p VaultOpParams) (json.RawMessage, error) {
	verify, err := p.verify()
	if err != nil {
		return nil, err
	}
	var lastErr error = ErrKeyNotFound
	for _, ep := range p.Endpoints {
		c, err := dialVault(ctx, vaultReg(ep), vault.DialOptions{AuthToken: staticToken(p.OwnerToken), VaultPolicy: verify})
		if err != nil {
			lastErr = err
			continue
		}
		raw, _, err := c.GetPolicyRaw(ctx, p.Handle)
		c.Close()
		if err == nil {
			return raw, nil
		}
		if !vaultSaysNotFound(err) {
			lastErr = err
		}
	}
	return nil, lastErr
}
