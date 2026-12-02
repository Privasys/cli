// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/seckey"
	"github.com/Privasys/cli/internal/secrets"
)

// Pinned security keys (wire formats §15.4, §15.5, §15.13). A security key
// pinned in a key's rules approves an operation with a signature over the
// operation's text, made here, on the approver's own machine: this CLI reads
// what it signs from the vaults themselves and prints it, and talks to the
// key directly, never through a browser. No web page and no server can obtain
// such a signature.

// directOption adds to a direct rule change.
type directOption struct {
	// enrol returns the enrolments the change needs, given the new policy in
	// the vaults' stored form.
	enrol func(target json.RawMessage) ([]vault.Enrolment, error)
}

const approvalProofFlag = "approval-proof"

// addApprovalProofFlag adds --approval-proof to a command whose operation a
// pinned security key may have to approve.
func addApprovalProofFlag(c *cobra.Command, persistent bool) {
	usage := "a security key's approval of this operation, from `privasys vault approve` (a file; repeatable)"
	if persistent {
		c.PersistentFlags().StringArray(approvalProofFlag, nil, usage)
		return
	}
	c.Flags().StringArray(approvalProofFlag, nil, usage)
}

// approvalProofContext is the command's context carrying the security-key
// approvals named by --approval-proof, if the command has the flag.
func approvalProofContext(cmd *cobra.Command) (context.Context, error) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	f := cmd.Flags().Lookup(approvalProofFlag)
	if f == nil {
		return ctx, nil
	}
	files, err := cmd.Flags().GetStringArray(approvalProofFlag)
	if err != nil || len(files) == 0 {
		return ctx, err
	}
	var proofs []vault.ApprovalEntry
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		e, err := secrets.ReadApprovalProof(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		proofs = append(proofs, e)
	}
	return secrets.WithCredentialProofs(ctx, proofs), nil
}

func newVaultCredentialCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "credential",
		Short: "Security keys that approve operations on vault keys",
	}
	c.AddCommand(newVaultCredentialRegisterCmd())
	return c
}

func newVaultCredentialRegisterCmd() *cobra.Command {
	var label, name string
	cmd := &cobra.Command{
		Use:         "register [--label <text>]",
		Annotations: rawOutput,
		Short:       "Register a security key for vault approvals and print it",
		Long: `Makes a new credential on a security key (on Windows, also Windows Hello), for the relying
party privasys-vault:, which no website can use. The key asks for its PIN or
fingerprint. Prints the credential as a policy principal: give it to
'privasys key-policy add-credential'.

On Windows the system's WebAuthn API talks to the key; on Linux and macOS the
CLI talks to it directly over USB (CTAP2) and asks for its PIN on the terminal.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := seckey.New()
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "Touch your security key and enter its PIN when asked.")
			id, cose, err := key.Register(name)
			if err != nil {
				return err
			}
			p := vault.CredentialPrincipal{
				CredentialID: base64.RawURLEncoding.EncodeToString(id),
				PublicKey:    base64.RawURLEncoding.EncodeToString(cose),
				Label:        label,
			}
			if _, err := vault.ParseCOSEKey(p.PublicKey); err != nil {
				return fmt.Errorf("the key's public key is not one the vaults accept: %w", err)
			}
			b, _ := json.MarshalIndent(p, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(b))
			return nil
		},
	}
	cmd.Flags().StringVar(&label, "label", "", "what the key is called on approval prompts (one line, at most 128 bytes)")
	cmd.Flags().StringVar(&name, "user", "vault approver", "the account name the key shows for this credential")
	return cmd
}

// readCredential reads a credential from JSON text or a file holding it.
func readCredential(s string) (vault.CredentialPrincipal, error) {
	data := []byte(s)
	if !strings.HasPrefix(strings.TrimSpace(s), "{") {
		b, err := os.ReadFile(s)
		if err != nil {
			return vault.CredentialPrincipal{}, err
		}
		data = b
	}
	var p vault.CredentialPrincipal
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return vault.CredentialPrincipal{}, fmt.Errorf("the credential: %w", err)
	}
	if p.CredentialID == "" {
		return vault.CredentialPrincipal{}, errors.New("the credential has no credential_id")
	}
	if _, err := vault.ParseCOSEKey(p.PublicKey); err != nil {
		return vault.CredentialPrincipal{}, fmt.Errorf("the credential's public key: %w", err)
	}
	return p, nil
}

func newKeyPolicyAddCredentialCmd() *cobra.Command {
	var credential string
	var ops []string
	var yes bool
	cmd := &cobra.Command{
		Use:   "add-credential <key-handle> --credential <json or file> [--op DeleteKey ...]",
		Short: "Require a pinned security key's approval for some operations",
		Long: `Adds a security key (from 'privasys vault credential register') to the key's
policy, in a manager slot, and makes every rule that lets a person perform one
of the named operations also require that key's approval, which the vaults
verify themselves. The key always approves rule changes too, so a sign-in alone
can never remove it.

The security key must be on this machine: it signs the enrolment, which proves
it is held, before you approve the change in the Privasys Wallet.

Vaults that predate pinned credentials refuse the new policy, and nothing
changes.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cred, err := readCredential(credential)
			if err != nil {
				return err
			}
			env, client, err := keyPolicyEnv(cmd)
			if err != nil {
				return err
			}
			handle := args[0]
			enrol := func(target json.RawMessage) ([]vault.Enrolment, error) {
				return enrolCredential(cmd, handle, target, cred)
			}
			summary := fmt.Sprintf("Require security key %q to approve %s and rule changes", credLabel(cred), strings.Join(ops, ", "))
			return directKeyPolicyChange(cmd, env, client, handle, summary, yes,
				func(cur json.RawMessage) (json.RawMessage, error) {
					return secrets.ExpectCredentialApprovals(cur, cred, ops)
				}, nil, directOption{enrol: enrol})
		},
	}
	cmd.Flags().StringVar(&credential, "credential", "", "the credential JSON, or a file holding it")
	cmd.Flags().StringArrayVar(&ops, "op", []string{"DeleteKey"}, "an operation the key must approve (repeatable; UpdatePolicy is always added)")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	_ = cmd.MarkFlagRequired("credential")
	return cmd
}

func credLabel(c vault.CredentialPrincipal) string {
	if c.Label != "" {
		return c.Label
	}
	if len(c.CredentialID) > 12 {
		return c.CredentialID[:12] + "…"
	}
	return c.CredentialID
}

// enrolCredential has the security key sign the enrolment text of the new
// policy: proof that the key being pinned is held (wire formats §15.5).
func enrolCredential(cmd *cobra.Command, handle string, target json.RawMessage, cred vault.CredentialPrincipal) ([]vault.Enrolment, error) {
	pd, err := vault.PolicyDigestJSON(target)
	if err != nil {
		return nil, fmt.Errorf("the new policy: %w", err)
	}
	slot, err := credentialSlot(target, cred.CredentialID)
	if err != nil {
		return nil, err
	}
	id, err := base64.RawURLEncoding.DecodeString(cred.CredentialID)
	if err != nil {
		return nil, errors.New("the credential id is not base64url")
	}
	key, err := seckey.New()
	if err != nil {
		return nil, err
	}
	text := vault.EnrolText(handle, pd)
	fmt.Fprintf(cmd.ErrOrStderr(), "Touch security key %q to prove it is held (enrolment of %s).\n", credLabel(cred), handle)
	ad, sig, err := key.Sign(id, []byte(text))
	if err != nil {
		return nil, err
	}
	a := vault.CredentialAssertion{AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad), Signature: base64.RawURLEncoding.EncodeToString(sig)}
	if err := vault.VerifyCredentialAssertion(cred, a, text); err != nil {
		return nil, fmt.Errorf("the security key's enrolment does not verify: %w", err)
	}
	return []vault.Enrolment{{Approver: vault.RefManager(slot), Assertion: a}}, nil
}

// credentialSlot is the manager slot holding the credential in policy.
func credentialSlot(policy json.RawMessage, credentialID string) (uint32, error) {
	var p struct {
		Principals struct {
			Managers []map[string]json.RawMessage `json:"managers"`
		} `json:"principals"`
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		return 0, fmt.Errorf("the key's policy: %w", err)
	}
	for i, m := range p.Principals.Managers {
		raw, ok := m["Credential"]
		if !ok {
			continue
		}
		var c vault.CredentialPrincipal
		if json.Unmarshal(raw, &c) == nil && c.CredentialID == credentialID {
			return uint32(i), nil
		}
	}
	return 0, errors.New("the key's policy does not pin this security key")
}

// bindingOpRule is the rule operation a binding op is approved under.
func bindingOpRule(op vault.BindingOp) (vault.Operation, bool) {
	switch op {
	case vault.BindDelete:
		return vault.OpDeleteKey, true
	case vault.BindExport:
		return vault.OpExportKey, true
	case vault.BindUpdatePolicyFrom:
		return vault.OpUpdatePolicy, true
	case vault.BindPromote:
		return vault.OpPromoteProfile, true
	case vault.BindDeleteAfter:
		return vault.OpDeleteKey, true
	}
	return "", false
}

func newVaultApproveCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "approve <request-file> --out <proof-file>",
		Short: "Approve an operation on a vault key with your security key",
		Long: `Reads an approval request (written by the command that needs it), and
rebuilds the operation from the key's vaults themselves: their identities, the
key's policy and its version, and what the operation changes. Nothing in the
request is trusted beyond where the vaults are, which operation is asked, and
the request's nonce and expiry. It prints the operation and the exact text,
asks you to confirm, then has your security key sign it, and writes the proof
to --out for the requester's --approval-proof.

You must be able to read the key's policy (its owner, a manager or an
auditor). Works on Windows, Linux and macOS (macOS not yet tested with a
hardware key).`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var req secrets.ApprovalRequest
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				return fmt.Errorf("the request: %w", err)
			}
			if err := approveRequest(cmd, env, req, out); err != nil {
				return err
			}
			return emitDone(cmd, env, map[string]interface{}{"status": "approved", "proof_file": out}, "Proof written to %s", out)
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "where to write the proof (a new file)")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}

// trustedConstellation finds, in the vault directory, the live constellation
// whose vaults are exactly `endpoints`, and returns its addressing: the build
// and attestation server to verify them against. A request naming any other
// set of vaults is refused.
func trustedConstellation(ctx context.Context, client *api.Client, endpoints []string) (*api.VaultDirectory, error) {
	want := map[string]bool{}
	for _, e := range endpoints {
		want[e] = true
	}
	live, err := client.LiveVaultConstellations(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the vault directory: %w", err)
	}
	for _, c := range live {
		d, err := client.VaultDirectoryAt(ctx, c.ID)
		if err != nil {
			continue
		}
		if len(d.Endpoints) != len(want) {
			continue
		}
		same := true
		for _, e := range d.Endpoints {
			if !want[e] {
				same = false
				break
			}
		}
		if same {
			return d, nil
		}
	}
	return nil, errors.New("the request's vaults are not a live constellation in the vault directory: refused")
}

func approveRequest(cmd *cobra.Command, env *Env, req secrets.ApprovalRequest, out string) error {
	ctx := cmd.Context()
	errOut := cmd.ErrOrStderr()
	if req.Version != secrets.ApprovalRequestVersion {
		return fmt.Errorf("the request is %q, not %q", req.Version, secrets.ApprovalRequestVersion)
	}
	ruleOp, ok := bindingOpRule(req.Op)
	if !ok {
		return fmt.Errorf("approving %q with a security key is not supported by this CLI yet", req.Op)
	}
	now := time.Now().Unix()
	if req.Exp <= now {
		return errors.New("the request has expired: ask for a new one")
	}
	if req.Exp > now+600 {
		return errors.New("the request's expiry is more than 600 s ahead: the vaults would refuse it")
	}
	if n, err := base64.RawURLEncoding.DecodeString(req.Nonce); err != nil || len(n) != 16 {
		return errors.New("the request's nonce is not 16 bytes, base64url")
	}
	if b, err := hex.DecodeString(req.MRENCLAVE); err != nil || len(b) != 32 {
		return errors.New("the request's MRENCLAVE is not 32 bytes of hex")
	}
	if len(req.Endpoints) == 0 || req.Handle == "" || req.CredentialID == "" {
		return errors.New("the request names no vaults, key or credential")
	}
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s exists: name a new file", out)
	}

	// The vaults' build and attestation server come from the vault directory
	// this CLI already trusts, never from the request (Security's review of
	// 3d5e988): a forged request naming its own attestation server could not
	// make a valid proof, but could show the approver another key or policy.
	client, err := apiClient(cmd, env)
	if err != nil {
		return err
	}
	dir, err := trustedConstellation(ctx, client, req.Endpoints)
	if err != nil {
		return err
	}
	if req.Audience != "" && dir.OIDCAudience != "" && req.Audience != dir.OIDCAudience {
		return fmt.Errorf("the request names audience %s, not the directory's %s: refused", req.Audience, dir.OIDCAudience)
	}
	if !strings.EqualFold(dir.MRENCLAVE, req.MRENCLAVE) {
		return fmt.Errorf("the request names vault build %s, but the directory says these vaults run %s: refused", req.MRENCLAVE, dir.MRENCLAVE)
	}
	if req.AttestationServer != "" && req.AttestationServer != dir.AttestationServer {
		return fmt.Errorf("the request names attestation server %s, not the directory's %s: refused", req.AttestationServer, dir.AttestationServer)
	}

	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	audience, err := vaultApprovalAudience(dir.OIDCAudience)
	if err != nil {
		return err
	}
	tok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
	if err != nil {
		return err
	}
	// The members, read from each vault over its own attested connection.
	ids, err := secrets.ConstellationIdentities(ctx, dir.Endpoints, dir.MRENCLAVE, dir.AttestationServer, attTok)
	if err != nil {
		return fmt.Errorf("read the vaults' identities: %w", err)
	}
	members := secrets.MemberIDs(ids)
	// The key's policy and version, from every vault: they must agree.
	held, err := secrets.ReadMemberPolicies(ctx, dir, tok, attTok, req.Handle)
	if err != nil {
		return err
	}
	cur := held[0]
	for _, m := range held[1:] {
		if m.PD != cur.PD || m.Version != cur.Version {
			return errors.New("the vaults hold different policies for this key: nothing can be approved until they agree")
		}
	}
	slot, err := credentialSlot(cur.Raw, req.CredentialID)
	if err != nil {
		return err
	}
	if slot != req.Slot {
		return fmt.Errorf("the request names manager %d, but the key's policy pins this security key at manager %d", req.Slot, slot)
	}
	slots, err := secrets.CredentialsFor(cur.Raw, string(ruleOp))
	if err != nil {
		return err
	}
	required := false
	var cred vault.CredentialPrincipal
	for _, s := range slots {
		if s.Slot == slot {
			required, cred = true, s.Credential
		}
	}
	if !required {
		return fmt.Errorf("the key's rules do not ask this security key to approve %s", req.Op)
	}

	// The target, computed here from what the vaults hold.
	target, change, err := credentialApprovalTarget(req, cur, vaultReader{ctx: ctx, dir: dir, tok: tok, attTok: attTok, handle: req.Handle})
	if err != nil {
		return err
	}
	text, err := secrets.CredentialText(members, req.Op, req.Handle, target, uint64(cur.Version), req.CredentialID, req.Nonce, req.Exp)
	if err != nil {
		return err
	}

	// What is signed is shown exactly as it is: a key name or a text that
	// holds a character nobody can see is not approved at all. The rest (the
	// new rules, a build's values) is shown with such characters written out.
	if err := refuseHidden(req.Handle, text); err != nil {
		return err
	}
	fmt.Fprintf(errOut, "\nKey:        %s\n", req.Handle)
	fmt.Fprintf(errOut, "Operation:  %s\n", output.Visible(change))
	fmt.Fprintf(errOut, "Policy:     version %d (%s)\n", cur.Version, shortPD(cur.PD))
	fmt.Fprintf(errOut, "Vaults:     %s, build %s\n", output.VisibleLine(dir.Name), output.VisibleLine(dir.MRENCLAVE))
	for i, ep := range dir.Endpoints {
		fmt.Fprintf(errOut, "            %s, member %s\n", output.VisibleLine(ep), shortPD(members[i]))
	}
	fmt.Fprintf(errOut, "Expires:    %s (in %d s)\n", time.Unix(req.Exp, 0).UTC().Format(time.RFC3339), req.Exp-now)
	fmt.Fprintf(errOut, "Your key:   %q (manager %d)\n\nThe exact text your security key signs:\n%s\n\n", credLabel(cred), slot, text)
	ok, err = confirmOnStdin(cmd, env, "Approve this operation with your security key?")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("not approved: nothing was signed")
	}
	key, err := seckey.New()
	if err != nil {
		return err
	}
	id, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		return errors.New("the credential id is not base64url")
	}
	fmt.Fprintln(errOut, "Touch your security key and enter its PIN when asked.")
	ad, sig, err := key.Sign(id, []byte(text))
	if err != nil {
		return err
	}
	a := vault.CredentialAssertion{AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad), Signature: base64.RawURLEncoding.EncodeToString(sig)}
	if err := vault.VerifyCredentialAssertion(cred, a, text); err != nil {
		return fmt.Errorf("the signature does not verify against the key the policy pins: %w", err)
	}
	entry := vault.ApprovalEntry{Approver: vault.RefManager(slot), Proof: vault.ApprovalProof{Credential: &vault.CredentialProof{
		CredentialID: req.CredentialID, Nonce: req.Nonce, Exp: req.Exp,
		AuthenticatorData: a.AuthenticatorData, Signature: a.Signature,
	}}}
	b, _ := json.MarshalIndent(entry, "", "  ")
	if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(errOut, "Approved. The proof is in %s; it is valid until %s.\n", out, time.Unix(req.Exp, 0).UTC().Format(time.RFC3339))
	return nil
}

// refuseHidden refuses to show or sign a key handle or a text with characters
// that do not show: an escape sequence there could rewrite the very lines the
// approver reads. The text has lines of its own, a handle has none.
func refuseHidden(handle, text string) error {
	if output.VisibleLine(handle) != handle {
		return fmt.Errorf("the key's name holds hidden characters (%s): refused, nothing was signed", output.VisibleLine(handle))
	}
	if output.Visible(text) != text {
		return errors.New("the text to sign holds hidden characters: refused, nothing was signed")
	}
	return nil
}

// confirmOnStdin asks on the terminal, whatever stdout is.
func confirmOnStdin(cmd *cobra.Command, env *Env, prompt string) (bool, error) {
	if env.NoInput {
		return false, errors.New("an approval is never given without a prompt: run this command interactively")
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N] ", output.Visible(prompt))
	var line string
	_, _ = fmt.Fscanln(os.Stdin, &line)
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes"), nil
}

// changedFields names the parts of a policy that differ between two forms.
func changedFields(a, b json.RawMessage) []string {
	var x, y map[string]any
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	px, _ := x["principals"].(map[string]any)
	py, _ := y["principals"].(map[string]any)
	var out []string
	for _, k := range []string{"owner", "managers", "auditors", "tees"} {
		if !jsonEqual(px[k], py[k]) {
			out = append(out, k)
		}
	}
	keys := map[string]bool{}
	for k := range x {
		keys[k] = true
	}
	for k := range y {
		keys[k] = true
	}
	var rest []string
	for k := range keys {
		if k != "principals" && !jsonEqual(x[k], y[k]) {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	out = append(out, rest...)
	if len(out) == 0 {
		return []string{"no visible change"}
	}
	return out
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func indentJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "    ", "  ") != nil {
		return string(raw)
	}
	return "    " + buf.String()
}
