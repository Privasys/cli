// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func newVaultCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "vault",
		Short: "Create and manage your vaults (key containers) and the keys in them",
		Long: `A vault is a container of keys that you own, backed by the Shamir-split vault
constellation so no single vault holds a key and the platform never sees the
material. Each vault is billed to your account; the number of vaults you may
create is set by your plan.`,
	}
	c.AddCommand(newVaultCreateCmd(), newVaultListCmd(), newVaultRmCmd(), newVaultKeyCmd(), newVaultServeCmd(), newVaultIdentityCmd(),
		newVaultCredentialCmd(), newVaultApproveCmd(), newVaultMarkDestroyedCmd())
	return c
}

func newVaultCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			v, err := client.CreateVault(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Created vault %v", v["name"])
			}
			return output.Emit(env.Format, v, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"id", fmt.Sprintf("%v", v["id"])},
					{"name", fmt.Sprintf("%v", v["name"])},
					{"kind", fmt.Sprintf("%v", v["kind"])},
				}}
			})
		},
	}
	return cmd
}

func newVaultListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List your vaults",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			vaults, err := client.ListVaults(cmd.Context())
			if err != nil {
				return err
			}
			return output.Emit(env.Format, vaults, func() output.Table {
				rows := make([][]string, 0, len(vaults))
				for _, v := range vaults {
					rows = append(rows, []string{
						fmt.Sprintf("%v", v["id"]), fmt.Sprintf("%v", v["name"]), fmt.Sprintf("%v", v["kind"]),
					})
				}
				return output.Table{Headers: []string{"ID", "NAME", "KIND"}, Rows: rows}
			})
		},
	}
	return cmd
}

func newVaultRmCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rm <vault-id>",
		Short: "Delete a vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			if err := client.DeleteVault(cmd.Context(), args[0]); err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Deleted vault %s", args[0])
			}
			return output.Emit(env.Format, map[string]any{"deleted": true}, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{{"deleted", "true"}}}
			})
		},
	}
	return cmd
}

func newVaultKeyCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "key",
		Short: "Create, list and remove keys in a vault",
	}
	c.AddCommand(newVaultKeyCreateCmd(), newVaultKeyListCmd(), newVaultKeyRmCmd(),
		newVaultKeySignCmd(), newVaultKeyPublicCmd(), newVaultKeyCardCmd(),
		newVaultKeyWrapCmd(), newVaultKeyUnwrapCmd(), newVaultKeyRotateCmd(), newVaultKeyRenewCmd(),
		newVaultKeyAuditCmd())
	return c
}

func newVaultKeyAuditCmd() *cobra.Command {
	var version, limit int
	cmd := &cobra.Command{
		Use:   "audit <vault-id> <name>",
		Short: "Show a key's audit log — every operation, who, allowed/denied (owner-readable)",
		Args:  cobra.ExactArgs(2),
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
			entries, vaultEp, err := secrets.ReadAuditInVault(cmd.Context(), p, limit)
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "%d audit entries from %s", len(entries), vaultEp)
			}
			return output.Emit(env.Format, entries, func() output.Table {
				rows := make([][]string, 0, len(entries))
				for _, e := range entries {
					ts := time.Unix(int64(e.Ts), 0).UTC().Format(time.RFC3339)
					rows = append(rows, []string{
						fmt.Sprintf("%d", e.Seq), ts, e.Op, e.Caller, e.Decision, e.Reason,
					})
				}
				return output.Table{Headers: []string{"SEQ", "TIME", "OP", "CALLER", "DECISION", "REASON"}, Rows: rows}
			})
		},
	}
	f := cmd.Flags()
	f.IntVar(&version, "version", 0, "key version (0 = current primary)")
	f.IntVar(&limit, "limit", 256, "max entries to return")
	return cmd
}

func newVaultKeyCreateCmd() *cobra.Command {
	var value, fromFile, keyType, kind, operatorApp string
	var providerFlags, memberFlags []string
	var randomBytes, threshold int
	var exportable bool
	cmd := &cobra.Command{
		Use:   "create <vault-id> <name>",
		Short: "Create a key in a vault (secret or signing key)",
		Long: `Creates a key in a vault. You authenticate; the platform verifies you may use
the vault, authors the key's owner-bound policy and mints a short-lived,
holder-of-key-bound grant; the CLI then creates the material directly on the
constellation. The platform never sees the key material.

--type secret (default): a Shamir-split secret across the constellation. Provide
  it with --value or --from-file, or omit both to generate --random-bytes.
--type p256: a managed ECDSA P-256 signing key — generated client-side, created
  whole on one vault, signed in-enclave (the private key never leaves), and
  non-exportable by default. Use 'vault key sign' / 'vault key public'.
--type aes: a managed AES-256-GCM wrapping key — 32 random bytes created whole on
  one vault; wrap/unwrap happen in-enclave (the key never leaves), non-exportable.
  Use 'vault key wrap' / 'vault key unwrap'.
--type ed25519: a threshold Ed25519 signing key — generated by the vaults
  together (distributed key generation), so no vault and not this CLI ever holds
  it; any --threshold of the vaults sign together (EdDSA). Never exportable.
  Use 'vault key sign' / 'vault key public'.

--kind wrapped-secret (requires --type aes and --operator-app <app-id>): a
  write-once sealed-credential key. You keep Wrap/Unwrap/DeleteKey; the operator
  app's attested enclave gets Unwrap ONLY, so it can read a credential you seal
  under the key but can neither reseal arbitrary data nor destroy the key. The
  JSON output includes a ready-to-paste key_ref for the app.

--provider and --member (--type p256 or aes): people at another identity
  provider (an organisation's Entra tenant, say) who may use the key, without a
  Privasys account. The vaults check their tokens themselves, against that
  provider's published keys. You stay the owner, at privasys.id: rule changes
  and the delete are approved in your wallet. Such a key is created with your
  own sign-in, beside the platform's grant. Give a member the key's card
  ('privasys vault key card') and they sign with 'privasys vault key sign
  --card'. For example, an Entra user with the role VaultSigner:

    privasys vault key create <vault-id> release-signer --type p256 \
      --provider iss=https://login.microsoftonline.com/<tenant>/v2.0,aud=<client id>,subject-claim=oid,roles-claim=roles \
      --member provider=1,sub=<object id>,role=VaultSigner,op=Sign

  The provider's aud must be an app registration of its own, used for the
  vaults only: members send its tokens to the key's vaults.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			claims, err := auth.Claims(tok)
			if err != nil {
				return err
			}
			sub, _ := claims["sub"].(string)
			if sub == "" {
				return fmt.Errorf("could not determine your subject from the session")
			}
			vaultKeyType, operational, err := resolveVaultKeyType(keyType)
			if err != nil {
				return err
			}
			switch kind {
			case "", "secret":
			case "wrapped-secret":
				if vaultKeyType != "Aes256GcmKey" {
					return fmt.Errorf("--kind wrapped-secret requires --type aes")
				}
				if operatorApp == "" {
					return fmt.Errorf("--kind wrapped-secret requires --operator-app <app-id>")
				}
			default:
				return fmt.Errorf("unknown --kind %q (want: secret | wrapped-secret)", kind)
			}
			// Used only to verify the vaults' own quotes during the RA-TLS dial.
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			vaultID, name := args[0], args[1]
			access, err := keyAccessFlags(providerFlags, memberFlags)
			if err != nil {
				return err
			}
			if access != nil && !operational {
				return errors.New("--provider and --member are for --type p256 or aes: a person at an outside provider uses a key, never exports it")
			}

			// An operational key (signing / wrapping) is whole + non-exportable
			// (in-enclave use only); a RawShare secret keeps the export default.
			exp := exportable
			if operational {
				exp = false
			}
			var addressing secrets.VaultAddressing
			mint := func(ctx context.Context, cnf string) (string, secrets.VaultAddressing, error) {
				grant, addr, merr := mintVaultKeyGrant(ctx, client, vaultID, name, vaultKeyType, cnf, exp, kind, operatorApp, access)
				if merr == nil {
					addressing = addr
				}
				return grant, addr, merr
			}

			var res *secrets.Result
			var publicKey []byte
			approvalSub, approveCreate := vaultCreateApprovals(env, cmd.ErrOrStderr(), vaultKeyDisplayName(ctx, client, vaultID, name))
			params := secrets.VaultCreateParams{Sub: sub, Exportable: exp, AttToken: attTok, MintGrant: mint,
				ApprovalSub: approvalSub, ApproveCreate: approveCreate, OwnerToken: ownerVaultToken(env)}
			switch {
			case vaultKeyType == secrets.ThresholdKeyType:
				res, publicKey, err = secrets.CreateThresholdKeyInVault(ctx, params, threshold)
			case vaultKeyType == "P256SigningKey":
				res, err = secrets.CreateSigningKeyInVault(ctx, params)
			case vaultKeyType == "Aes256GcmKey":
				res, err = secrets.CreateAesKeyInVault(ctx, params)
			default:
				var secret []byte
				if secret, err = resolveSecretMaterial(value, fromFile, randomBytes); err == nil {
					params.Secret = secret
					res, err = secrets.CreateInVault(ctx, params)
				}
			}
			if err != nil {
				return err
			}
			if !env.Quiet {
				if vaultKeyType == secrets.ThresholdKeyType {
					output.Success(cmd.ErrOrStderr(), "Created threshold Ed25519 key %s on %d vaults (any %d sign)",
						res.Handle, res.Total, res.Threshold)
				} else if operational {
					output.Success(cmd.ErrOrStderr(), "Created %s %s on %s", vaultKeyType, res.Handle, res.Endpoint)
				} else {
					output.Success(cmd.ErrOrStderr(), "Created key %s (%d/%d vaults, threshold %d)",
						res.Handle, res.Created, res.Total, res.Threshold)
				}
			}
			// For a wrapped-secret, hand back a ready-to-paste key_ref the
			// operator app takes verbatim (the attestation token lets the
			// app verify the vaults' quotes when it unwraps).
			var payload any = res
			if publicKey != nil {
				payload = map[string]any{
					"handle": res.Handle, "type": vaultKeyType, "vaults": res.Total,
					"threshold": res.Threshold, "exportable": false,
					"public_key_b64url": base64.RawURLEncoding.EncodeToString(publicKey),
					"expires_at":        addressing.ExpiresAt,
				}
			}
			if kind == "wrapped-secret" {
				payload = map[string]any{
					"handle": res.Handle, "created": res.Created, "total": res.Total,
					"threshold": res.Threshold, "exportable": res.Exportable,
					"cnf_x5t_s256": res.Thumbprint, "endpoint": res.Endpoint,
					"key_ref": map[string]any{
						"handle":             res.Handle,
						"endpoints":          addressing.Endpoints,
						"mrenclave":          addressing.MRENCLAVE,
						"attestation_server": addressing.AttServer,
						"attestation_token":  attTok,
						"threshold":          addressing.Threshold,
					},
				}
			}
			return output.Emit(env.Format, payload, func() output.Table {
				rows := [][]string{{"handle", res.Handle}}
				if publicKey != nil {
					rows = append(rows, []string{"type", vaultKeyType},
						[]string{"vaults", fmt.Sprintf("%d (any %d sign)", res.Total, res.Threshold)},
						[]string{"public key", base64.RawURLEncoding.EncodeToString(publicKey)})
				} else if operational {
					rows = append(rows, []string{"type", vaultKeyType}, []string{"vault", res.Endpoint})
				} else {
					rows = append(rows, []string{"vaults", fmt.Sprintf("%d/%d (threshold %d)", res.Created, res.Total, res.Threshold)})
				}
				rows = append(rows, []string{"exportable", fmt.Sprintf("%t", res.Exportable)})
				if addressing.ExpiresAt != "" {
					rows = append(rows, []string{"expires", expiryCell(addressing.ExpiresAt, time.Now())})
				}
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: rows}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&keyType, "type", "secret", "key type: secret | p256 (signing) | aes (wrapping) | ed25519 (threshold signing)")
	f.IntVar(&threshold, "threshold", 0, "--type ed25519: how many vaults must sign together (0 = the constellation's threshold)")
	f.StringVar(&value, "value", "", "secret value (a string); --type secret only")
	f.StringVar(&fromFile, "from-file", "", "read the secret bytes from a file; --type secret only")
	f.IntVar(&randomBytes, "random-bytes", 32, "generate this many random bytes when no value/file is given")
	f.BoolVar(&exportable, "exportable", true, "allow the owner to export a secret later (signing keys are never exportable by default)")
	f.StringVar(&kind, "kind", "", "key kind: secret (default) | wrapped-secret (write-once operator Unwrap; requires --type aes and --operator-app)")
	f.StringVar(&operatorApp, "operator-app", "", "app id whose attested enclave gets Unwrap only (--kind wrapped-secret)")
	f.StringArrayVar(&providerFlags, "provider", nil, "an outside identity provider: iss=<https issuer>,aud=<audience>[,subject-claim=oid][,roles-claim=roles][,jwks-uri=<url>] (repeatable; the first is provider 1)")
	f.StringArrayVar(&memberFlags, "member", nil, "a person who may use the key: provider=<n>,sub=<subject>[,role=<role>...],op=<Sign|Wrap|Unwrap|Mac>... (repeatable)")
	return cmd
}

// resolveVaultKeyType maps the --type flag to the vault KeyType + whether it is
// an operational (whole-key, in-enclave, non-exportable) type vs a RawShare
// secret.
func resolveVaultKeyType(t string) (vaultKeyType string, operational bool, err error) {
	switch t {
	case "", "secret", "raw", "RawShare":
		return "", false, nil // "" => the platform defaults to RawShare
	case "p256", "P256", "P256SigningKey", "ecdsa-p256":
		return "P256SigningKey", true, nil
	case "aes", "aes256", "Aes256GcmKey", "aes-256-gcm":
		return "Aes256GcmKey", true, nil
	case "ed25519", "Ed25519", "eddsa", "EdDSA", "FrostEd25519":
		return secrets.ThresholdKeyType, true, nil
	default:
		return "", false, fmt.Errorf("unknown --type %q (want: secret | p256 | aes | ed25519)", t)
	}
}

// mintVaultKeyGrant asks the platform to mint the grant for a new key and maps
// the response into the addressing the agent needs.
func mintVaultKeyGrant(ctx context.Context, client *api.Client, vaultID, name, keyType, cnf string, exportable bool, kind, operatorApp string, access json.RawMessage) (string, secrets.VaultAddressing, error) {
	r, err := client.MintVaultKeyGrant(ctx, vaultID, name, keyType, cnf, exportable, kind, operatorApp, access)
	if err != nil {
		return "", secrets.VaultAddressing{}, err
	}
	handle, _ := r.Key["handle"].(string)
	if err := secrets.CheckVaultKeyHandle(vaultID, name, handle); err != nil {
		return "", secrets.VaultAddressing{}, err
	}
	expires, _ := r.Key["expires_at"].(string)
	return r.Grant, secrets.VaultAddressing{
		Handle:    handle,
		Endpoints: r.Constellation.Endpoints,
		MRENCLAVE: r.Constellation.MRENCLAVE,
		AttServer: r.Constellation.AttestationServer,
		Threshold: r.Constellation.Threshold,
		ExpiresAt: expires,
		Audience:  r.Constellation.OIDCAudience,

		OwnerTokenRequired: r.OwnerTokenRequired,
	}, nil
}

// vaultKeyAddressing builds the params to dial the constellation for an
// owner-authenticated op (sign / public) on an existing key.
// resolveVaultKeyHandle resolves a key name to its constellation handle and its
// home (the constellation it was created on; "" when the catalogue has none, so
// the active one) via the catalogue. version 0 = the current primary (highest
// version); version N pins a specific version (so data signed/wrapped under an
// old version still verifies/unwraps). Falls back to the v1 handle shape for
// uncatalogued keys.
func resolveVaultKeyHandle(ctx context.Context, client *api.Client, vaultID, name string, version int) (handle, home string, err error) {
	keys, err := client.ListVaultKeys(ctx, vaultID)
	if err != nil {
		return "", "", err
	}
	best, bestHome, bestV := "", "", -1
	for _, k := range keys {
		if fmt.Sprintf("%v", k["name"]) != name {
			continue
		}
		v := 0
		if vf, ok := k["version"].(float64); ok {
			v = int(vf)
		}
		h, _ := k["handle"].(string)
		home, _ := k["constellation_id"].(string)
		if version > 0 {
			if v == version {
				if err := secrets.CheckVaultKeyHandle(vaultID, name, h); err != nil {
					return "", "", err
				}
				return h, home, nil
			}
			continue
		}
		if v > bestV {
			bestV, best, bestHome = v, h, home
		}
	}
	if best != "" {
		if err := secrets.CheckVaultKeyHandle(vaultID, name, best); err != nil {
			return "", "", err
		}
		return best, bestHome, nil
	}
	if version > 0 {
		return "", "", fmt.Errorf("version %d of key %q not found", version, name)
	}
	return "vaults/" + vaultID + "/" + name, "", nil // legacy / uncatalogued
}

func vaultKeyAddressing(ctx context.Context, cmd *cobra.Command, env *Env, client *api.Client, vaultID, name string, version int) (secrets.VaultOpParams, error) {
	handle, home, err := resolveVaultKeyHandle(ctx, client, vaultID, name, version)
	if err != nil {
		return secrets.VaultOpParams{}, err
	}
	// The key lives on its home constellation, which after a vault roll is no
	// longer the active one; a key with no recorded home is on the active one.
	dir, err := client.VaultDirectoryAt(ctx, home)
	if err != nil {
		return secrets.VaultOpParams{}, fmt.Errorf("the constellation holding key %q: %w", name, err)
	}
	// The audience the constellation's vaults accept.
	ownerTok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, dir.OIDCAudience)
	if err != nil {
		return secrets.VaultOpParams{}, err
	}
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	// A re-created name is used only once the vaults confirm it (§9.3.1).
	if err := secrets.CheckReCreatedName(ctx, dir, ownerTok, attTok, vaultID, name, handle); err != nil {
		return secrets.VaultOpParams{}, err
	}
	return secrets.VaultOpParams{
		Handle:     handle,
		Endpoints:  dir.Endpoints,
		MRENCLAVE:  dir.MRENCLAVE,
		AttServer:  dir.AttestationServer,
		AttToken:   attTok,
		OwnerToken: ownerTok,
		ApproveV2:  vaultKeyApprover(cmd, env, client, dir.OIDCAudience, vaultID, name),
		// A pinned wallet holder's record, from privasys.id's mailbox.
		HolderRecord: func(ctx context.Context, holderID string) ([]vault.SignedStatement, error) {
			bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return nil, err
			}
			return secrets.FetchHolderRecord(ctx, env.Cfg.Issuer, bearer, holderID)
		},
	}, nil
}

// vaultKeyApprover asks the owner for a binding v2 approval on a vault key,
// named on the wallet as the owner named it, for the audience its vaults accept.
func vaultKeyApprover(cmd *cobra.Command, env *Env, client *api.Client, vaultAudience, vaultID, name string) func(context.Context, secrets.ApprovalV2) (string, error) {
	return func(ctx context.Context, a secrets.ApprovalV2) (string, error) {
		audience, err := vaultApprovalAudience(vaultAudience)
		if err != nil {
			return "", err
		}
		bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
		if err != nil {
			return "", err
		}
		a.Audience = audience
		a.Context = withCardName(a.Context, vaultKeyDisplayName(ctx, client, vaultID, name))
		return secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, a, secrets.OpenBrowser, cmd.ErrOrStderr())
	}
}

func newVaultKeySignCmd() *cobra.Command {
	var fromFile string
	var version int
	var prehashed bool
	var card cardSignFlags
	cmd := &cobra.Command{
		Use:   "sign <vault-id> <name> [message]",
		Short: "Sign a message with a vault signing key (in-enclave; key never leaves)",
		Long: `Signs with a vault signing key inside the enclaves; the private key never
leaves the constellation. A threshold Ed25519 key (--type ed25519) is signed by
the vaults together (EdDSA), each checking the key's policy against your session.
For a P-256 key: By default the vault hashes the message (SHA-256) and signs.
With --prehashed the input IS a pre-computed 32-byte SHA-256 digest (64 hex
chars, or the raw bytes via --from-file), signed raw (CKM_ECDSA) — what TLS
stacks and code signers need, avoiding a double hash.

With --card, a person at another identity provider (an organisation's Entra
tenant, say), named on the key as a member, signs with their own token from
that provider, read from stdin, and needs no Privasys account. The card comes
from the key's owner ('privasys vault key card'). The vaults' attestation is
checked at --attestation-server, the organisation's own attestation server,
with the same token:

  privasys vault key sign --card release-signer.json --token-stdin \
    --attestation-server https://attest.example.com/verify "message"

Your organisation's app registration for the vaults must be its own audience,
used for nothing else: the token you give is checked against the audience the
card names, and a token for another audience is refused before it is sent.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if card.file != "" {
				return cobra.MaximumNArgs(1)(cmd, args)
			}
			return cobra.RangeArgs(2, 3)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if card.file != "" {
				return signWithCard(cmd, card, args, fromFile, prehashed)
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			msg, err := resolveSignMessage(args, fromFile)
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
			keyType, _ := getPrimaryVaultKeyType(cmd.Context(), client, args[0], args[1])
			var res *secrets.SignResult
			if keyType == secrets.ThresholdKeyType {
				if prehashed {
					return fmt.Errorf("an Ed25519 key signs the message itself: --prehashed does not apply")
				}
				res, err = secrets.SignThresholdInVault(cmd.Context(), p, msg)
			} else if prehashed {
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
			sigB64 := base64.StdEncoding.EncodeToString(res.Signature)
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Signed (%s) on %s", res.Alg, res.Vault)
			}
			return output.Emit(env.Format, map[string]any{"alg": res.Alg, "vault": res.Vault, "signature_b64": sigB64}, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"alg", res.Alg},
					{"signature", sigB64},
				}}
			})
		},
	}
	cmd.Flags().StringVar(&fromFile, "from-file", "", "read the message bytes from a file")
	cmd.Flags().IntVar(&version, "version", 0, "key version to use (0 = current primary)")
	card.add(cmd)
	cmd.Flags().BoolVar(&prehashed, "prehashed", false, "the input is a 32-byte SHA-256 digest (64 hex chars or raw bytes); sign it raw (CKM_ECDSA), no re-hash")
	return cmd
}

func resolveSignMessage(args []string, fromFile string) ([]byte, error) {
	if fromFile != "" {
		return os.ReadFile(fromFile)
	}
	if len(args) == 3 {
		return []byte(args[2]), nil
	}
	return nil, fmt.Errorf("provide a message argument or --from-file")
}

func newVaultKeyPublicCmd() *cobra.Command {
	var version int
	cmd := &cobra.Command{
		Use:   "public <vault-id> <name>",
		Short: "Print a vault key's public half as a JWK",
		Args:  cobra.ExactArgs(2),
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
			res, err := secrets.GetPublicKeyInVault(cmd.Context(), p)
			if err != nil {
				return err
			}
			jwk, err := jwkFromPublicKey(res.KeyType, res.PublicKey)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, jwk, func() output.Table {
				rows := [][]string{{"kty", fmt.Sprintf("%v", jwk["kty"])}, {"crv", fmt.Sprintf("%v", jwk["crv"])}}
				rows = append(rows, []string{"x", fmt.Sprintf("%v", jwk["x"])})
				if y, ok := jwk["y"]; ok {
					rows = append(rows, []string{"y", fmt.Sprintf("%v", y)})
				}
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: rows}
			})
		},
	}
	cmd.Flags().IntVar(&version, "version", 0, "key version (0 = current primary)")
	return cmd
}

// jwkFromPublicKey encodes a vault public key as a JWK. A P-256 signing key's
// public material is the SEC1 uncompressed point (0x04 || X(32) || Y(32)).
func jwkFromPublicKey(keyType string, pub []byte) (map[string]any, error) {
	switch keyType {
	case "P256SigningKey":
		if len(pub) != 65 || pub[0] != 0x04 {
			return nil, fmt.Errorf("expected a 65-byte uncompressed P-256 point, got %d bytes", len(pub))
		}
		return map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(pub[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(pub[33:65]),
		}, nil
	case secrets.ThresholdKeyType:
		// RFC 8037: an Ed25519 public key is an OKP JWK.
		if len(pub) != 32 {
			return nil, fmt.Errorf("expected a 32-byte Ed25519 public key, got %d bytes", len(pub))
		}
		return map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		}, nil
	default:
		return nil, fmt.Errorf("key type %q has no public key", keyType)
	}
}

func newVaultKeyWrapCmd() *cobra.Command {
	var fromFile string
	cmd := &cobra.Command{
		Use:   "wrap <vault-id> <name> [plaintext]",
		Short: "Encrypt data under a vault AES-256-GCM key (in-enclave; key never leaves)",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			pt, err := resolveSignMessage(args, fromFile)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			p, err := vaultKeyAddressing(cmd.Context(), cmd, env, client, args[0], args[1], 0)
			if err != nil {
				return err
			}
			ct, iv, vaultEp, err := secrets.WrapInVault(cmd.Context(), p, pt, nil, nil)
			if err != nil {
				return err
			}
			ctB64 := base64.StdEncoding.EncodeToString(ct)
			ivB64 := base64.StdEncoding.EncodeToString(iv)
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Wrapped on %s", vaultEp)
			}
			return output.Emit(env.Format, map[string]any{"ciphertext_b64": ctB64, "iv_b64": ivB64, "vault": vaultEp}, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"ciphertext", ctB64},
					{"iv", ivB64},
				}}
			})
		},
	}
	cmd.Flags().StringVar(&fromFile, "from-file", "", "read the plaintext bytes from a file")
	return cmd
}

func newVaultKeyUnwrapCmd() *cobra.Command {
	var ciphertextB64, ivB64 string
	var version int
	cmd := &cobra.Command{
		Use:   "unwrap <vault-id> <name> --ciphertext <b64> --iv <b64>",
		Short: "Decrypt data under a vault AES-256-GCM key (in-enclave)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if ciphertextB64 == "" || ivB64 == "" {
				return fmt.Errorf("--ciphertext and --iv are required (base64)")
			}
			ct, err := base64.StdEncoding.DecodeString(ciphertextB64)
			if err != nil {
				return fmt.Errorf("--ciphertext: %w", err)
			}
			iv, err := base64.StdEncoding.DecodeString(ivB64)
			if err != nil {
				return fmt.Errorf("--iv: %w", err)
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			p, err := vaultKeyAddressing(cmd.Context(), cmd, env, client, args[0], args[1], version)
			if err != nil {
				return err
			}
			pt, vaultEp, err := secrets.UnwrapInVault(cmd.Context(), p, ct, iv, nil)
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Unwrapped on %s", vaultEp)
			}
			// Plaintext to stdout (raw) for table; base64 for json/yaml.
			if env.Format == "table" || env.Format == "" {
				cmd.OutOrStdout().Write(pt)
				if len(pt) > 0 && pt[len(pt)-1] != '\n' {
					cmd.OutOrStdout().Write([]byte("\n"))
				}
				return nil
			}
			return output.Emit(env.Format, map[string]any{"plaintext_b64": base64.StdEncoding.EncodeToString(pt), "vault": vaultEp}, nil)
		},
	}
	f := cmd.Flags()
	f.StringVar(&ciphertextB64, "ciphertext", "", "base64 ciphertext (from 'vault key wrap')")
	f.StringVar(&ivB64, "iv", "", "base64 IV (from 'vault key wrap')")
	f.IntVar(&version, "version", 0, "key version that wrapped the data (0 = current primary)")
	return cmd
}

func newVaultKeyListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list <vault-id>",
		Short: "List the keys in a vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			keys, err := client.ListVaultKeys(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return output.Emit(env.Format, keys, func() output.Table {
				rows := make([][]string, 0, len(keys))
				now := time.Now()
				for _, k := range keys {
					exp, _ := k["expires_at"].(string)
					rows = append(rows, []string{
						fmt.Sprintf("%v", k["name"]), fmt.Sprintf("%v", k["version"]), fmt.Sprintf("%v", k["key_type"]),
						fmt.Sprintf("%v", k["kind"]), fmt.Sprintf("%v", k["exportable"]), expiryCell(exp, now),
					})
				}
				return output.Table{Headers: []string{"NAME", "VERSION", "TYPE", "KIND", "EXPORTABLE", "EXPIRES"}, Rows: rows}
			})
		},
	}
	return cmd
}

func newVaultKeyRmCmd() *cobra.Command {
	var catalogueOnly bool
	cmd := &cobra.Command{
		Use:   "rm <vault-id> <name>",
		Short: "Delete a key — destroys the material on the constellation, then the catalogue entry",
		Long: `Deletes a key. By default it cryptographically destroys the key material on
the constellation (owner-authenticated DeleteKey, idempotent) and then removes
the catalogue entry. Use --catalogue-only to forget the key in your listing
without destroying the material on the vaults.`,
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
			deletedOn := []string{}
			if !catalogueOnly {
				p, err := vaultKeyAddressing(cmd.Context(), cmd, env, client, args[0], args[1], 0)
				if err != nil {
					return err
				}
				dctx, err := approvalProofContext(cmd)
				if err != nil {
					return err
				}
				if deletedOn, err = secrets.DestroyKeyInVault(dctx, p); err != nil {
					return fmt.Errorf("destroy key material: %w", err)
				}
			}
			if err := client.DeleteVaultKey(cmd.Context(), args[0], args[1]); err != nil {
				return err
			}
			if !env.Quiet {
				if catalogueOnly {
					output.Success(cmd.ErrOrStderr(), "Removed key %s from the catalogue (material left on the vaults)", args[1])
				} else {
					output.Success(cmd.ErrOrStderr(), "Deleted key %s (material destroyed on %d vault(s))", args[1], len(deletedOn))
				}
			}
			return output.Emit(env.Format, map[string]any{"deleted": true, "destroyed_on": deletedOn}, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"deleted", "true"},
					{"material_destroyed_on", fmt.Sprintf("%d vault(s)", len(deletedOn))},
				}}
			})
		},
	}
	cmd.Flags().BoolVar(&catalogueOnly, "catalogue-only", false, "remove the catalogue entry only; leave the material on the vaults")
	addApprovalProofFlag(cmd, false)
	return cmd
}

// getPrimaryVaultKeyType returns the key_type of a key's current primary version.
// vaultKeyDisplayName names a vault key on the owner's wallet approval: "key
// <name> in vault <vault name>", or "key <name>" when the vault's name cannot
// be read. Owner-given names only, since it travels in the wallet push.
func vaultKeyDisplayName(ctx context.Context, client *api.Client, vaultID, name string) string {
	if vn := client.KeyVaultName(ctx, vaultID); vn != "" {
		return "key " + name + " in vault " + vn
	}
	return "key " + name
}

func getPrimaryVaultKeyType(ctx context.Context, client *api.Client, vaultID, name string) (string, error) {
	keys, err := client.ListVaultKeys(ctx, vaultID)
	if err != nil {
		return "", err
	}
	best, bestV := "", -1
	for _, k := range keys {
		if fmt.Sprintf("%v", k["name"]) != name {
			continue
		}
		v := 0
		if vf, ok := k["version"].(float64); ok {
			v = int(vf)
		}
		if v > bestV {
			bestV = v
			best, _ = k["key_type"].(string)
		}
	}
	if bestV < 0 {
		return "", fmt.Errorf("key %q not found in vault", name)
	}
	return best, nil
}

// rotateVaultKeyGrant asks the platform to mint a grant for a new key version and
// maps the response into the addressing the agent needs.
func rotateVaultKeyGrant(ctx context.Context, client *api.Client, vaultID, name, cnf string) (string, secrets.VaultAddressing, error) {
	r, err := client.RotateVaultKeyGrant(ctx, vaultID, name, cnf)
	if err != nil {
		return "", secrets.VaultAddressing{}, err
	}
	handle, _ := r.Key["handle"].(string)
	if err := secrets.CheckVaultKeyHandle(vaultID, name, handle); err != nil {
		return "", secrets.VaultAddressing{}, err
	}
	expires, _ := r.Key["expires_at"].(string)
	return r.Grant, secrets.VaultAddressing{
		Handle:    handle,
		Endpoints: r.Constellation.Endpoints,
		MRENCLAVE: r.Constellation.MRENCLAVE,
		AttServer: r.Constellation.AttestationServer,
		Threshold: r.Constellation.Threshold,
		ExpiresAt: expires,
		Audience:  r.Constellation.OIDCAudience,

		OwnerTokenRequired: r.OwnerTokenRequired,
	}, nil
}

func newVaultKeyRotateCmd() *cobra.Command {
	var value, fromFile string
	var randomBytes int
	cmd := &cobra.Command{
		Use:   "rotate <vault-id> <name>",
		Short: "Create a new primary version of a key (old versions kept for verify/unwrap)",
		Long: `Rotates a key: creates a NEW primary version with fresh material, generated
client-side. Operations (sign/wrap) use the new primary; old versions are
retained so data signed/wrapped under them still verifies/unwraps (pin with
--version on sign/public/unwrap). For p256/aes keys the new material is generated
automatically; for a secret, provide --value/--from-file/--random-bytes.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			claims, err := auth.Claims(tok)
			if err != nil {
				return err
			}
			sub, _ := claims["sub"].(string)
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			vaultID, name := args[0], args[1]
			keyType, err := getPrimaryVaultKeyType(ctx, client, vaultID, name)
			if err != nil {
				return err
			}
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			mint := func(ctx context.Context, cnf string) (string, secrets.VaultAddressing, error) {
				return rotateVaultKeyGrant(ctx, client, vaultID, name, cnf)
			}
			params := secrets.VaultCreateParams{Sub: sub, AttToken: attTok, MintGrant: mint, OwnerToken: ownerVaultToken(env)}
			var res *secrets.Result
			switch keyType {
			case "P256SigningKey":
				res, err = secrets.CreateSigningKeyInVault(ctx, params)
			case "Aes256GcmKey":
				res, err = secrets.CreateAesKeyInVault(ctx, params)
			case secrets.ThresholdKeyType:
				res, _, err = secrets.CreateThresholdKeyInVault(ctx, params, 0)
			default:
				params.Exportable = true
				var secret []byte
				if secret, err = resolveSecretMaterial(value, fromFile, randomBytes); err == nil {
					params.Secret = secret
					res, err = secrets.CreateInVault(ctx, params)
				}
			}
			if err != nil {
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Rotated %s — new primary %s", name, res.Handle)
			}
			return output.Emit(env.Format, res, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"name", name},
					{"new_handle", res.Handle},
					{"type", keyType},
				}}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&value, "value", "", "new secret value (secret keys only)")
	f.StringVar(&fromFile, "from-file", "", "read new secret bytes from a file (secret keys only)")
	f.IntVar(&randomBytes, "random-bytes", 32, "random bytes for a rotated secret when no value/file given")
	return cmd
}

func newVaultKeyRenewCmd() *cobra.Command {
	var threshold int
	cmd := &cobra.Command{
		Use:   "renew <vault-id> <name>",
		Short: "Renew a threshold Ed25519 key: same public key, fresh shares, a fresh 90 days",
		Long: `Renews a threshold Ed25519 key (--type ed25519) before it expires, keeping its
handle and its public key. As 'secrets renew' does for a secret, the key goes to
the active vault constellation: renewed in place when it is already there,
moved there after a vault roll.

Its old vaults deal fresh shares of the same key to the new ones; no vault,
and not this CLI, holds the key at any point. You approve the renewal in your
wallet: the approval names the exact vaults and build the key goes to.

--threshold changes how many vaults must sign (default: the constellation's).`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			claims, err := auth.Claims(tok)
			if err != nil {
				return err
			}
			sub, _ := claims["sub"].(string)
			if sub == "" {
				return fmt.Errorf("could not determine your subject from the session")
			}
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			vaultID, name := args[0], args[1]
			keyType, err := getPrimaryVaultKeyType(ctx, client, vaultID, name)
			if err != nil {
				return err
			}
			if keyType != secrets.ThresholdKeyType {
				return fmt.Errorf("renew keeps a threshold (ed25519) key's public key; use 'vault key rotate' for a %s key", keyType)
			}
			res, err := secrets.RenewThresholdKeyInVault(ctx, secrets.ThresholdRenewParams{
				Sub: sub, AttToken: attTok, Threshold: threshold,
				Token: func(ctx context.Context, aud string) (string, error) {
					return auth.VaultTokenFor(ctx, env.Cfg.Issuer, aud)
				},
				DisplayName: vaultKeyDisplayName(ctx, client, vaultID, name),
				ApproveV2: func(ctx context.Context, a secrets.ApprovalV2) (string, error) {
					audience, err := vaultApprovalAudience(a.Audience)
					if err != nil {
						return "", err
					}
					bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
					if err != nil {
						return "", err
					}
					a.Audience = audience
					a.Context = withCardName(a.Context, vaultKeyDisplayName(ctx, client, vaultID, name))
					return secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, a, secrets.OpenBrowser, cmd.ErrOrStderr())
				},
				Mint: func(ctx context.Context, cnf string) (string, string, secrets.RenewConstellation, secrets.RenewConstellation, error) {
					r, err := client.RenewVaultKeyGrant(ctx, vaultID, name, cnf)
					if err != nil {
						return "", "", secrets.RenewConstellation{}, secrets.RenewConstellation{}, err
					}
					handle, _ := r.Key["handle"].(string)
					if err := secrets.CheckVaultKeyHandle(vaultID, name, handle); err != nil {
						return "", "", secrets.RenewConstellation{}, secrets.RenewConstellation{}, err
					}
					target := secrets.RenewConstellation{
						ID: r.Constellation.ID, Endpoints: r.Constellation.Endpoints, MRENCLAVE: r.Constellation.MRENCLAVE,
						AttestationServer: r.Constellation.AttestationServer, Threshold: r.Constellation.Threshold,
						Audience: r.Constellation.OIDCAudience,
					}
					home := secrets.RenewConstellation{
						ID: r.Home.ID, Endpoints: r.Home.Endpoints, MRENCLAVE: r.Home.MRENCLAVE,
						AttestationServer: r.Home.AttestationServer, Audience: r.Home.OIDCAudience,
					}
					return r.Grant, handle, target, home, nil
				},
			})
			if err != nil {
				return err
			}
			expires, err := client.CompleteVaultKeyRenewal(ctx, vaultID, name, res.Constellation)
			if err != nil {
				return fmt.Errorf("renewed on the vaults, but the catalogue was not updated (run renew again): %w", err)
			}
			pub := base64.RawURLEncoding.EncodeToString(res.PublicKey)
			if !env.Quiet {
				how := "moved to the active constellation"
				if res.InPlace {
					how = "in place"
				}
				output.Success(cmd.ErrOrStderr(), "Renewed %s %s: %d vaults (any %d sign), same public key", res.Handle, how, res.Vaults, res.Threshold)
			}
			return output.Emit(env.Format, map[string]any{
				"handle": res.Handle, "public_key_b64url": pub, "vaults": res.Vaults,
				"threshold": res.Threshold, "in_place": res.InPlace,
				"constellation_id": res.Constellation, "expires_at": expires,
			}, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"handle", res.Handle},
					{"public key", pub},
					{"vaults", fmt.Sprintf("%d (any %d sign)", res.Vaults, res.Threshold)},
					{"expires", expiryCell(expires, time.Now())},
				}}
			})
		},
	}
	cmd.Flags().IntVar(&threshold, "threshold", 0, "how many vaults must sign after the renewal (0 = the constellation's threshold)")
	return cmd
}

// vaultCreateApprovals are what a create of a re-created vault key name
// (".../new-<k>", formats §9.3.1) needs: the subject the key's vaults will
// see (that of the owner's token for their audience) and the owner's create
// approval in the Privasys Wallet, its card named as every card for the key
// is (cardName).
func vaultCreateApprovals(env *Env, out io.Writer, cardName string) (func(context.Context, string) (string, error), func(context.Context, secrets.ApprovalV2) (string, error)) {
	sub := func(ctx context.Context, reported string) (string, error) {
		audience, err := vaultApprovalAudience(reported)
		if err != nil {
			return "", err
		}
		tok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
		if err != nil {
			return "", err
		}
		claims, err := auth.Claims(tok)
		if err != nil {
			return "", err
		}
		s, _ := claims["sub"].(string)
		if s == "" {
			return "", fmt.Errorf("the vault token names no subject")
		}
		return s, nil
	}
	approve := func(ctx context.Context, a secrets.ApprovalV2) (string, error) {
		audience, err := vaultApprovalAudience(a.Audience)
		if err != nil {
			return "", err
		}
		a.Audience = audience
		a.Context = withCardName(a.Context, cardName)
		bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
		if err != nil {
			return "", err
		}
		return secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, a, secrets.OpenBrowser, out)
	}
	return sub, approve
}
