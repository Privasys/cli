// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// Outside providers on a vault key (wire formats §15.2): --provider names an
// identity provider beyond privasys.id (an organisation's Entra tenant), and
// --member a person there who may use the key. privasys.id is provider 0, so
// the first --provider is provider 1.
//
//	--provider iss=https://login.microsoftonline.com/<tenant>/v2.0,aud=<client id>,subject-claim=oid,roles-claim=roles
//	--member provider=1,sub=<object id>,role=VaultSigner,op=Sign

// keyAccessFlags parses the flags into the control plane's access body;
// nil when neither is given.
func keyAccessFlags(providers, members []string) (json.RawMessage, error) {
	if len(providers) == 0 && len(members) == 0 {
		return nil, nil
	}
	type member struct {
		Provider uint32            `json:"provider"`
		Sub      string            `json:"sub"`
		Roles    []string          `json:"roles,omitempty"`
		Ops      []vault.Operation `json:"ops"`
	}
	var body struct {
		Providers []vault.ProviderEntry `json:"providers"`
		Members   []member              `json:"members"`
	}
	for i, s := range providers {
		fields, err := keyValues(s)
		if err != nil {
			return nil, fmt.Errorf("--provider %d: %w", i+1, err)
		}
		var p vault.ProviderEntry
		for _, kv := range fields {
			switch kv[0] {
			case "iss":
				p.Iss = kv[1]
			case "aud":
				p.Aud = kv[1]
			case "subject-claim":
				p.SubjectClaim = kv[1]
			case "roles-claim":
				p.RolesClaim = kv[1]
			case "jwks-uri":
				p.JWKSURI = kv[1]
			default:
				return nil, fmt.Errorf("--provider %d: unknown field %q (iss, aud, subject-claim, roles-claim, jwks-uri)", i+1, kv[0])
			}
		}
		body.Providers = append(body.Providers, p)
	}
	if err := vault.CheckProviders(body.Providers); err != nil {
		return nil, err
	}
	for i, s := range members {
		fields, err := keyValues(s)
		if err != nil {
			return nil, fmt.Errorf("--member %d: %w", i+1, err)
		}
		m := member{Provider: 1}
		for _, kv := range fields {
			switch kv[0] {
			case "provider":
				n, err := strconv.ParseUint(kv[1], 10, 32)
				if err != nil || int(n) > len(body.Providers) {
					return nil, fmt.Errorf("--member %d: provider %q is not 0 (privasys.id) or one of the --provider flags", i+1, kv[1])
				}
				m.Provider = uint32(n)
			case "sub":
				m.Sub = kv[1]
			case "role":
				m.Roles = append(m.Roles, kv[1])
			case "op":
				m.Ops = append(m.Ops, vault.Operation(kv[1]))
			default:
				return nil, fmt.Errorf("--member %d: unknown field %q (provider, sub, role, op)", i+1, kv[0])
			}
		}
		if m.Sub == "" || len(m.Ops) == 0 {
			return nil, fmt.Errorf("--member %d: sub and at least one op are required", i+1)
		}
		body.Members = append(body.Members, m)
	}
	if len(body.Providers) == 0 || len(body.Members) == 0 {
		return nil, errors.New("--provider and --member go together: name the provider and the people at it")
	}
	return json.Marshal(body)
}

// keyValues splits "a=1,b=2" into pairs. A value may hold '=' but not ','.
func keyValues(s string) ([][2]string, error) {
	var out [][2]string
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("%q is not key=value", part)
		}
		out = append(out, [2]string{k, v})
	}
	return out, nil
}

// ownerVaultToken gives the owner's own token for the vaults' audience, for
// a key whose owner is at one of its providers.
func ownerVaultToken(env *Env) func(ctx context.Context, audience string) (string, error) {
	return func(ctx context.Context, audience string) (string, error) {
		return auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
	}
}

// KeyCardVersion names the key card format.
const KeyCardVersion = "privasys-vault-key-card/v1"

// keyCard is what a member needs to reach a key without a Privasys account:
// where it is and which enclave holds it. It holds nothing secret. The member
// trusts it as they trust the owner who gave it: the vaults are still checked
// over RA-TLS against MRENCLAVE, at the member's own attestation server.
type keyCard struct {
	Version           string   `json:"version"`
	Handle            string   `json:"handle"`
	KeyType           string   `json:"key_type,omitempty"`
	Endpoints         []string `json:"endpoints"`
	MRENCLAVE         string   `json:"mrenclave"`
	AttestationServer string   `json:"attestation_server"`
	// Audiences are the audiences of the key's outside providers: a
	// member's token is sent only when its aud is one of them, so a card
	// can never draw out a token meant for anything else.
	Audiences []string `json:"audiences"`
}

func (c keyCard) check() error {
	if c.Version != KeyCardVersion {
		return fmt.Errorf("not a key card (version %q)", c.Version)
	}
	if c.Handle == "" || len(c.Endpoints) == 0 || len(c.Endpoints) > 32 {
		return errors.New("the card names no key or no vaults")
	}
	for _, ep := range c.Endpoints {
		if _, _, err := net.SplitHostPort(ep); err != nil || strings.ContainsAny(ep, "/@ ") {
			return fmt.Errorf("the card names a vault that is not host:port: %q", ep)
		}
	}
	if b, err := hex.DecodeString(c.MRENCLAVE); err != nil || len(b) != 32 {
		return errors.New("the card's mrenclave is not 32 bytes of hex")
	}
	if len(c.Audiences) == 0 {
		return errors.New("the card names no provider audience: the key has no outside members")
	}
	for _, a := range c.Audiences {
		if broadAudience(a) {
			return fmt.Errorf("the card names %q, a broad audience no key's provider may use: refused", a)
		}
	}
	return nil
}

// broadAudience reports an audience that serves far more than one app
// (Microsoft Graph, Azure management): a card naming it could steer a
// member into sending such a token, so none is ever sent.
func broadAudience(a string) bool {
	switch strings.TrimRight(strings.ToLower(strings.TrimSpace(a)), "/") {
	case "00000003-0000-0000-c000-000000000000", "https://graph.microsoft.com",
		"https://management.azure.com", "https://management.core.windows.net",
		"797f4846-ba00-4fd7-ba43-dac1f8f63013":
		return true
	}
	return false
}

// tokenAudienceOn refuses a token whose aud is not exactly one of the card's
// audiences (read without checking the signature: the vault checks it).
func tokenAudienceOn(tok string, audiences []string) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return errors.New("stdin holds no token")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("the token is unreadable")
	}
	var c struct {
		Aud json.RawMessage `json:"aud"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return errors.New("the token is unreadable")
	}
	var auds []string
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		auds = []string{one}
	} else if json.Unmarshal(c.Aud, &auds) != nil {
		return errors.New("the token names no audience")
	}
	if len(auds) != 1 || auds[0] == "" {
		return errors.New("the token must name exactly one audience")
	}
	for _, a := range audiences {
		if a == auds[0] {
			return nil
		}
	}
	return fmt.Errorf("the token is for %q, which is not the key's provider audience: nothing was sent", auds[0])
}

func newVaultKeyCardCmd() *cobra.Command {
	var out string
	var version int
	cmd := &cobra.Command{
		Use:   "card <vault-id> <name> [--out <file>]",
		Short: "Print a key's card: where a member at another provider finds it",
		Long: `Prints the card a member of the key uses with 'privasys vault key sign --card':
the key's handle, its vaults and the enclave measurement they must prove. It
holds nothing secret; give it to the people the key names (--member).`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			p, err := vaultKeyAddressing(cmd.Context(), cmd, env, client, args[0], args[1], version)
			if err != nil {
				return err
			}
			kt, _ := getPrimaryVaultKeyType(cmd.Context(), client, args[0], args[1])
			c := keyCard{Version: KeyCardVersion, Handle: p.Handle, KeyType: kt, Endpoints: p.Endpoints,
				MRENCLAVE: p.MRENCLAVE, AttestationServer: p.AttServer}
			// The audiences come from the key's own policy on its vaults.
			raw, err := secrets.KeyPolicyRaw(cmd.Context(), p)
			if err != nil {
				return fmt.Errorf("read the key's policy: %w", err)
			}
			var kp vault.KeyPolicy
			if err := json.Unmarshal(raw, &kp); err != nil {
				return fmt.Errorf("the key's policy: %w", err)
			}
			for i, pr := range kp.Providers {
				if i > 0 {
					c.Audiences = append(c.Audiences, pr.Aud)
				}
			}
			if err := c.check(); err != nil {
				return err
			}
			if out == "" {
				return output.Emit(env.Format, c, func() output.Table {
					return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
						{"handle", c.Handle}, {"key type", c.KeyType}, {"vaults", strings.Join(c.Endpoints, ", ")},
						{"mrenclave", c.MRENCLAVE}, {"attestation server", c.AttestationServer},
					}}
				})
			}
			b, err := json.MarshalIndent(c, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Wrote the card of %s to %s", p.Handle, out)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "write the card to this file")
	cmd.Flags().IntVar(&version, "version", 0, "key version (0 = current primary)")
	return cmd
}

// cardSignFlags are vault key sign's flags for a member at another provider.
type cardSignFlags struct {
	file       string
	tokenStdin bool
	attServer  string
}

func (f *cardSignFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.file, "card", "", "sign as a member at another provider, with the key's card (from 'privasys vault key card')")
	cmd.Flags().BoolVar(&f.tokenStdin, "token-stdin", false, "--card: read your token from your provider on stdin")
	cmd.Flags().StringVar(&f.attServer, "attestation-server", "", "--card: your organisation's attestation server, which takes the same token")
}

// signWithCard signs as a member at another provider: the token comes from
// stdin and is sent only to the card's vaults and to the attestation server
// the member named.
func signWithCard(cmd *cobra.Command, f cardSignFlags, args []string, fromFile string, prehashed bool) error {
	if !f.tokenStdin {
		return errors.New("--card needs --token-stdin: your token from your provider")
	}
	if f.attServer == "" {
		return errors.New("--card needs --attestation-server: your organisation's attestation server, which checks the vaults' quotes with your token")
	}
	raw, err := os.ReadFile(f.file)
	if err != nil {
		return err
	}
	var c keyCard
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("the card: %w", err)
	}
	if err := c.check(); err != nil {
		return err
	}
	tok, err := bufio.NewReader(io.LimitReader(cmd.InOrStdin(), 64<<10)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	tok = strings.TrimSpace(tok)
	if err := tokenAudienceOn(tok, c.Audiences); err != nil {
		return err
	}
	var msg []byte
	switch {
	case fromFile != "":
		if msg, err = os.ReadFile(fromFile); err != nil {
			return err
		}
	case len(args) == 1:
		msg = []byte(args[0])
	default:
		return errors.New("provide a message argument or --from-file")
	}
	p := secrets.VaultOpParams{Handle: c.Handle, Endpoints: c.Endpoints, MRENCLAVE: c.MRENCLAVE,
		AttServer: f.attServer, AttToken: tok, OwnerToken: tok, OwnAttServer: true}
	var res *secrets.SignResult
	if prehashed {
		digest, derr := secrets.DigestBytes(msg)
		if derr != nil {
			return derr
		}
		res, err = secrets.SignPrehashInVault(cmd.Context(), p, digest)
	} else {
		res, err = secrets.SignInVault(cmd.Context(), p, msg)
	}
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(res.Signature)
	format := ""
	if env, err := loadEnv(cmd); err == nil {
		format = env.Format
	}
	return output.Emit(format, map[string]any{"alg": res.Alg, "vault": res.Vault, "signature_b64": sig}, func() output.Table {
		return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{{"alg", res.Alg}, {"signature", sig}}}
	})
}
