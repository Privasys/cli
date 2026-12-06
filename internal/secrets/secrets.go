// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package secrets implements `secrets create`: an agent (or developer), acting
// for a signed-in user, creates a user-owned key in the vault constellation.
//
// Flow (the key-creation-grants design, CLI/user path):
//  1. Generate an ephemeral RA-TLS client leaf; its SHA-256 thumbprint is the
//     holder-of-key binding (`cnf.x5t#S256`).
//  2. Build the KeyPolicy (owner = Oidc{privasys.id, sub}, owner may export/
//     delete; exportable).
//  3. Ask the IdP for a key-creation grant bound to that policy + thumbprint.
//  4. Generate the secret material.
//  5. Shamir-split it and create one share per vault over mutual RA-TLS,
//     presenting the leaf (so the vault's cnf check passes).
//
// The cert/policy/grant steps are plain Go (here). Step 5 dials the vaults over
// RA-TLS and lives behind the `ratls` build tag (see create_ratls.go); the
// released binary is always built with it.
package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/idphttp"
	cliratls "github.com/Privasys/cli/internal/ratls"
)

const grantPath = "/vault/key-creation-grant"

// Last-resort fallbacks for the production vault constellation, used only when
// the live directory (GET /api/v1/vaults) is unavailable. The CLI normally
// discovers the active constellation (endpoints + MRENCLAVE + attestation
// server) from the directory — the same source container apps and the SDK use —
// so these need not track every vault cutover. The 2-of-4 SGX constellation,
// one member per machine: Paris, London, Roubaix, Montreal.
var DefaultEndpoints = []string{
	"141.94.219.130:8619",  // Paris
	"198.244.201.58:8619",  // London
	"51.77.20.31:8619",     // Roubaix
	"148.113.165.151:8619", // Montreal
}

const (
	// Fallback pin (prod-v0.42.0, Paris, London, Roubaix, Montreal on 8619). The directory is the
	// source of truth; this is only used if /api/v1/vaults can't be reached.
	// Keep it current with the ACTIVE constellation: a stale value still
	// answers on the old ports but holds none of the live keys, so a stale
	// fallback fails obscurely — "key not found" or a policy denial — instead
	// of simply being unreachable.
	DefaultMRENCLAVE = "6313a1799cd5afc7d97b12572f1e21bca0b616cbd8bac6328b9c076a25abb5cb"
	DefaultAttServer = cliratls.PrivasysAttServer
)

// CreateParams carries everything needed to create a user secret.
type CreateParams struct {
	Issuer     string   // IdP origin
	Bearer     string   // the user's access token
	Sub        string   // the user's subject (owner of the key)
	Handle     string   // vault key handle, must fall under users/<sub>/
	Secret     []byte   // the key material
	Exportable bool     // whether the owner may export it later
	Endpoints  []string // constellation vault endpoints (host:port)
	Threshold  int      // Shamir k (e.g. 2 of n)
	MRENCLAVE  string   // expected vault MRENCLAVE (hex)
	AttServer  string   // attestation server verify endpoint
	AttToken   string   // aud=attestation-server bearer for quote verification

	// bindingV2 is set by Create when the vaults run a binding v2 build.
	bindingV2 bool
}

// VaultAddressing is the constellation a vault key is created on, returned by
// the platform alongside the grant.
type VaultAddressing struct {
	Handle    string
	Endpoints []string
	MRENCLAVE string
	AttServer string
	Threshold int
	ExpiresAt string // RFC 3339, from the catalogue; "" if unknown
	// Audience is the audience the constellation's vaults accept.
	Audience string
	// OwnerTokenRequired: the key's owner is at one of its providers (wire
	// formats §15.3), so the vault creates it only with the owner's own
	// token for Audience beside the grant.
	OwnerTokenRequired bool
}

// VaultCreateParams creates a key in a user-facing vault using a grant the
// platform mints (the platform authors the policy + catalogues the key; the
// agent creates the material). The platform never sees the material.
type VaultCreateParams struct {
	Sub        string // the key owner's subject
	Secret     []byte // the key material
	Exportable bool
	AttToken   string // aud=attestation-server bearer for quote verification
	// MintGrant asks the platform to mint a grant for a key bound to the agent's
	// holder-of-key cnf, returning the grant and the constellation addressing.
	MintGrant func(ctx context.Context, cnf string) (grant string, addr VaultAddressing, err error)
	// ApproveCreate asks the owner to approve creating a re-created name
	// ("…/new-<k>", formats §9.3.1) and returns the approval token. Nil:
	// such a create is refused before anything is sent.
	ApproveCreate func(ctx context.Context, a ApprovalV2) (string, error)
	// ApprovalSub is the subject the key's vaults see: the sub of the owner's
	// vault-audience token, which must own the grant's policy.
	ApprovalSub func(ctx context.Context, audience string) (string, error)
	// OwnerToken returns the owner's own token for the vaults' audience, for
	// a key whose owner is at one of its providers. Nil: such a key is
	// refused before anything is sent.
	OwnerToken func(ctx context.Context, audience string) (string, error)
}

// Result summarises a created secret (no key material).
type Result struct {
	Handle     string `json:"handle"`
	Created    int    `json:"created"` // vaults that accepted a share
	Total      int    `json:"total"`
	Threshold  int    `json:"threshold"`
	Exportable bool   `json:"exportable"`
	Thumbprint string `json:"cnf_x5t_s256"`
	Endpoint   string `json:"endpoint,omitempty"` // single-enclave keys: the holding vault
}

// VaultOpParams addresses an existing key in the constellation for an
// owner-authenticated in-enclave operation (Sign / GetKeyInfo). The owner
// authenticates with their OIDC bearer (the key policy's owner principal); no
// holder-of-key cert is needed once the key exists.
type VaultOpParams struct {
	Handle     string   // the key handle (vaults/<vault-id>/<name>)
	Endpoints  []string // constellation vault endpoints to try (the holder is one of them)
	MRENCLAVE  string   // expected vault MRENCLAVE (hex)
	AttServer  string   // attestation server verify endpoint
	AttToken   string   // aud=attestation-server bearer for quote verification
	OwnerToken string   // the owner's OIDC bearer (aud = the vault audience)
	// ApproveV2 asks the owner for a binding v2 approval and returns its token,
	// for an operation the key's policy gates on v2. Nil: such an operation is
	// refused before anything is sent.
	ApproveV2 func(ctx context.Context, a ApprovalV2) (string, error)
	// HolderRecord reads a pinned wallet holder's record from privasys.id's
	// mailbox, for keys whose rule needs a holder's approval (wire formats
	// §13). Nil: the record the vaults already hold is used.
	HolderRecord func(ctx context.Context, holderID string) ([]vault.SignedStatement, error)
	// OwnAttServer: AttServer is the caller's own attestation server (an
	// organisation's), named on the command line, and AttToken is the caller's
	// token for it. Without it a token goes to Privasys's server only.
	OwnAttServer bool
}

// SignResult is an in-enclave signature (the private key never left the vault).
type SignResult struct {
	Signature []byte `json:"-"`
	Alg       string `json:"alg"`
	Vault     string `json:"vault"`
}

// PublicKeyResult is a key's public half (signing keys).
type PublicKeyResult struct {
	KeyType   string `json:"key_type"`
	PublicKey []byte `json:"-"`
	Vault     string `json:"vault"`
	// ExpiresAt is when the vaults stop serving the key (RFC 3339). Nothing
	// extends it; a long-lived key needs renewing before then.
	ExpiresAt     string `json:"expires_at,omitempty"`
	PolicyVersion uint32 `json:"policy_version"`
	// Handle is the generation a lookup by name resolved (LocateSecret).
	Handle string `json:"handle,omitempty"`
	// Warning names a generation the lookup passed over.
	Warning string `json:"warning,omitempty"`
}

// ErrKeyNotFound: every vault reached answered that it holds no such key.
var ErrKeyNotFound = errors.New("key not found")

// UserKeyTTLSeconds is the lifetime of a user-owned key: the vaults' 90-day cap.
// Without it in the policy the vaults apply their 30-day default.
const UserKeyTTLSeconds = 90 * 24 * 60 * 60

// AuditRecord is one entry of a key's tamper-evident audit log (who did what).
type AuditRecord struct {
	Seq      uint64 `json:"seq"`
	Ts       uint64 `json:"ts"`
	Op       string `json:"op"`
	Caller   string `json:"caller"`
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// DigestBytes normalises a pre-hashed sign input to the raw 32-byte SHA-256
// digest: 64 hex chars (the natural CLI/agent form) or the 32 raw bytes.
func DigestBytes(in []byte) ([]byte, error) {
	if len(in) == 64 {
		if b, err := hex.DecodeString(strings.TrimSpace(string(in))); err == nil {
			return b, nil
		}
	}
	if len(in) == 32 {
		return in, nil
	}
	return nil, fmt.Errorf("prehashed sign expects a 32-byte SHA-256 digest (64 hex chars or 32 raw bytes); got %d bytes", len(in))
}

// staticToken is an AuthTokenSource over a fixed bearer (the owner's token).
type staticToken string

func (t staticToken) Token(context.Context) (string, error) { return string(t), nil }

// generateClientCert makes an ephemeral P-256 self-signed leaf used as the
// holder-of-key client certificate. It returns the cert and its base64url
// SHA-256 thumbprint (the `cnf.x5t#S256` value the grant is bound to).
func generateClientCert(sub string) (*tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "privasys-cli secrets " + sub},
		NotBefore:    time.Now().Add(-1 * time.Minute),
		NotAfter:     time.Now().Add(10 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(der)
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if leaf, perr := x509.ParseCertificate(der); perr == nil {
		cert.Leaf = leaf
	}
	return cert, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// stepUpFreshSeconds is how recently the owner must have completed a WebAuthn
// step-up for the vault to honour an ExportKey. Keep it short: export is the
// dangerous read.
const stepUpFreshSeconds = 300

// userKeyPolicyJSON builds the per-key policy as the JSON the vault expects:
// owner = Oidc{privasys.id, sub}; the owner may delete and update; the owner
// principal is immutable. When exportable, ExportKey is its own rule gated on a
// fresh, operation-bound WebAuthn step-up (Condition::OidcStepUp), so a leaked
// owner bearer alone cannot export — the owner must additionally prove a fresh
// wallet assertion bound to this exact export. Hand-built (no SDK import) so
// this stays in the plain-Go path.
func userKeyPolicyJSON(issuer, sub string, exportable, v2 bool) json.RawMessage {
	stepUp := map[string]interface{}{
		"required_amr":      []string{"webauthn"},
		"operation_bound":   true,
		"fresh_for_seconds": stepUpFreshSeconds,
	}
	if v2 {
		// On a v2 vault build, approval by default: every owner operation is
		// gated on a bound step-up naming the constellation's members.
		stepUp["binding"] = 2
	}
	requires := []interface{}{map[string]interface{}{"OidcStepUp": stepUp}}
	manage := map[string]interface{}{
		"ops":        []string{"DeleteKey", "UpdatePolicy"},
		"principals": []string{"Owner"},
	}
	if v2 {
		manage["requires"] = requires
	}
	operations := []interface{}{manage}
	if exportable {
		operations = append(operations, map[string]interface{}{
			"ops":        []string{"ExportKey"},
			"principals": []string{"Owner"},
			"requires":   requires,
		})
	}
	policy := map[string]interface{}{
		"version": 1,
		"principals": map[string]interface{}{
			"owner": map[string]interface{}{
				"Oidc": map[string]interface{}{"issuer": issuer, "sub": sub},
			},
		},
		"operations": operations,
		"mutability": map[string]interface{}{"immutable": []string{"Owner"}},
		"lifecycle":  map[string]interface{}{"ttl_seconds": UserKeyTTLSeconds},
	}
	b, _ := json.Marshal(policy)
	return b
}

// AppDEKGenerationSize is the byte length of the generation prefix the
// enclave-os manager prepends to each app volume-DEK share (its `generationSize`
// const). App-DEK exports set ExportParams.GenerationSize to this.
const AppDEKGenerationSize = 16

// ExportParams carries everything needed to export a user secret. Authn is the
// owner OIDC bearer plus, when the key's policy asks for one, a binding v2
// approval made in the Privasys Wallet; the key material is reconstructed from
// the vault shares in memory and returned only to the caller (never logged or
// printed).
type ExportParams struct {
	Issuer        string   // IdP origin
	Bearer        string   // the owner's access token, valid at the vaults (of Audience)
	Audience      string   // the audience the vaults accept; the step-up is issued for it ("" = the default)
	Sub           string   // the user's subject (owner of the key)
	Handle        string   // vault key handle (users/<sub>/...)
	Endpoints     []string // constellation vault endpoints (host:port)
	Threshold     int      // Shamir k (vaults needed to reconstruct)
	MRENCLAVE     string   // expected vault MRENCLAVE (hex)
	AttServer     string   // attestation server verify endpoint
	AttToken      string   // aud=attestation-server bearer for quote verification
	RequireStepUp bool     // when set, read the key's policy and ask for the approval it names
	// DisplayName names the key on the owner's approval, e.g. "secret home-1"
	// or "app my-app". It travels in the wallet push, so it holds only names
	// the owner gave, never a subject or key material.
	DisplayName string
	// Assert marks a caller that cannot show the owner an approval (an agent,
	// a test). A set Assert makes an export that needs an approval fail at
	// once instead of waiting on the wallet; it is never called, since an
	// in-process authenticator cannot make a binding v2 approval. Leave nil
	// for a human owner, whose approval progress is reported on Out.
	Assert StepUpAssertFunc
	Out    io.Writer     // progress for the human ceremony (defaults to stderr)
	Open   BrowserOpener // optional: open the system-passkey fallback page
	// GenerationSize > 0 means the per-vault material is generation-prefixed
	// (`generation(GenerationSize) || share`), the layout the enclave-os manager
	// uses for app volume DEKs. 0 (default) = raw shares (user secrets).
	GenerationSize int
}

// ExportResult summarises an export (no key material).
type ExportResult struct {
	Handle      string `json:"handle"`
	Retrieved   int    `json:"retrieved"` // vaults that returned a share
	Total       int    `json:"total"`
	Threshold   int    `json:"threshold"`
	Fingerprint string `json:"fingerprint"` // sha256: of the reconstructed key
}

// fingerprint returns a non-reversible identifier for key material so a caller
// can confirm WHICH key was exported without revealing it.
func fingerprint(material []byte) string {
	sum := sha256.Sum256(material)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

// grantRequest mirrors the IdP's POST /vault/key-creation-grant body.
type grantRequest struct {
	Scope      string          `json:"scope"`
	KeyType    string          `json:"key_type"`
	Exportable bool            `json:"exportable"`
	Policy     json.RawMessage `json:"policy"`
	CnfX5tS256 string          `json:"cnf_x5t_s256"`
	TTLSeconds int64           `json:"ttl_seconds,omitempty"`
}

// requestGrant asks the IdP for a key-creation grant and returns the JWT.
func requestGrant(ctx context.Context, p CreateParams, cnf string) (string, error) {
	body, _ := json.Marshal(grantRequest{
		Scope:      "users/" + p.Sub,
		KeyType:    "RawShare",
		Exportable: p.Exportable,
		Policy:     userKeyPolicyJSON(p.Issuer, p.Sub, p.Exportable, p.bindingV2),
		CnfX5tS256: cnf,
		TTLSeconds: 120,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Issuer+grantPath, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+p.Bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := idphttp.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("key-creation grant %d: %s", resp.StatusCode, data)
	}
	var out struct {
		Grant string `json:"grant"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	if out.Grant == "" {
		return "", fmt.Errorf("idp returned no grant")
	}
	return out.Grant, nil
}

// ErrKeyDeleted: the vaults hold only a deleted key's record (formats §9.3,
// a tombstone): it was there and is gone. It also matches ErrKeyNotFound, so
// every path that treats a missing key as absent treats a deleted one alike.
var ErrKeyDeleted = errors.New("key deleted")

// keyGone reports a vault answer meaning the key is not there: never held
// (the vault's own "key not found"), or deleted (a tombstone). Nothing else
// counts: an error that merely mentions "not found" (a dial failure, a policy
// rule, a refusal) is not an answer about the key.
func keyGone(err error) (gone, deleted bool) {
	if err == nil {
		return false, false
	}
	if vault.IsKeyDeleted(err) {
		return true, true
	}
	return vaultSaysNotFound(err), false
}

// vaultSaysNotFound reports the vault's own answer for a handle it does not
// hold, exactly "key not found".
func vaultSaysNotFound(err error) bool {
	var ve *vault.ErrVaultError
	return errors.As(err, &ve) && strings.TrimSpace(ve.Message) == "key not found"
}

// DeletedError says a key was deleted, with the vault's record of it when a
// vault gave one. It matches both ErrKeyDeleted and ErrKeyNotFound.
type DeletedError struct {
	Handle    string
	Tombstone *vault.KeyTombstone // nil when the vault gave no record
}

func (e *DeletedError) Error() string {
	if e.Tombstone == nil {
		return fmt.Sprintf("key %q was deleted", e.Handle)
	}
	t := e.Tombstone
	msg := fmt.Sprintf("key %q was deleted on %s (%s)", e.Handle, unixDate(t.DeletedAt), t.Op)
	if t.Successor != "" && t.Successor != "-" {
		msg += ", replaced by " + t.Successor
	}
	return msg + "; its name is held until " + unixDate(t.ExpiresAt)
}

// Is makes a DeletedError match ErrKeyDeleted and ErrKeyNotFound.
func (e *DeletedError) Is(target error) bool {
	return target == ErrKeyDeleted || target == ErrKeyNotFound
}

func unixDate(s uint64) string {
	if s == 0 {
		return "an unknown date"
	}
	return time.Unix(int64(s), 0).UTC().Format(time.RFC3339)
}

// deletedErr says handle was deleted, with the tombstone err carries if any.
func deletedErr(handle string, err error) error {
	de := &DeletedError{Handle: handle}
	var kd *vault.ErrKeyDeleted
	if errors.As(err, &kd) {
		t := kd.Tombstone
		de.Tombstone = &t
	}
	return de
}
