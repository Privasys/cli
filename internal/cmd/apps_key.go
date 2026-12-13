// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
	"github.com/Privasys/cli/internal/secrets"
	"github.com/Privasys/cli/internal/vaultrelease"
)

// backupRepositoryInfo must match the runtime's backup.RepositoryInfo: it turns
// an app key into its backup repository password. Part of the owner's recovery
// contract; never change it.
const backupRepositoryInfo = "privasys/backup-repository/v1"

func newAppsKeyCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "key",
		Short: "Manage your app's own storage key (BYOK)",
		Long: `An app created with --key-provider byok encrypts its storage, and its backups,
under a key YOU create and hold. The platform never sees it: the vaults each
keep a share, only your app's approved versions can reconstruct it, and the copy
you keep lets you re-create it on new vaults after a disaster, or open your
backups with stock kopia without Privasys at all.`,
	}
	c.AddCommand(newAppsKeyCreateCmd(), newAppsKeyRotateCmd(), newAppsKeyBackupPasswordCmd(), newAppsKeyDeleteOldCmd(), newAppsKeyRetireReleaseCmd())
	return c
}

func newAppsKeyRotateCmd() *cobra.Command {
	var out, fromFile string
	var certDomains []string
	cmd := &cobra.Command{
		Use:   "rotate <app> (--out <new-key-file> | --from-file <new-key-file>)",
		Short: "Rotate your app's key onto new material you hold",
		Long: `Moves a running BYOK app onto a new key: the new key is created on the vaults
from material you hold (generated into --out, written BEFORE anything is sent,
or brought with --from-file), then the app's enclave re-wraps its volume and its
backup repository onto it. No data is re-encrypted, and every backup, old and
new, opens with the new key afterwards.

Keep the OLD key file too until the backups made before the rotation have aged
out: a point-in-time view of the repository from before the rotation still
needs it.

For an app with its own domains the new key also means a new certificate
account. The command shows the domains and what that does, and asks;
--accept-new-certificate-account names the domains to accept without a prompt.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (out == "") == (fromFile == "") {
				return fmt.Errorf("give exactly one of --out (generate the new key) or --from-file (bring it)")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			material, err := appKeyMaterial(out, fromFile)
			if err != nil {
				return err
			}
			defer zero(material)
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
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			var versionID, enclaveID string
			granted := false
			// One decision for both halves: a rotation must not stop between them.
			ca := certAccount{cmd: cmd, env: env, named: certDomains}
			res, err := secrets.CreateAppKeyInVault(ctx, secrets.VaultCreateParams{
				Sub: sub, Secret: material, Exportable: true, AttToken: attTok,
				MintGrant: func(ctx context.Context, cnf string) (string, secrets.VaultAddressing, error) {
					var r *api.AppKeyRotateGrant
					err := ca.change(func(accepted bool) (err error) {
						r, err = client.RotateAppKeyGrant(ctx, appID, cnf, accepted)
						return err
					})
					if err != nil {
						return "", secrets.VaultAddressing{}, err
					}
					granted = true
					versionID, enclaveID = r.VersionID, r.EnclaveID
					return r.Grant, secrets.VaultAddressing{
						Handle: r.Handle, Endpoints: r.Constellation.Endpoints,
						MRENCLAVE: r.Constellation.MRENCLAVE, AttServer: r.Constellation.AttestationServer,
						Threshold: r.Constellation.Threshold,
					}, nil
				},
			})
			if err != nil {
				if out != "" && !granted {
					return fmt.Errorf("%w (the key written to %s was not sent to any vault: run this again with --from-file %s instead of --out, or delete the file)", err, out, out)
				}
				return err
			}
			if !env.Quiet {
				output.Success(cmd.ErrOrStderr(), "Created the new key %s (%d/%d vaults, %s); re-wrapping the app onto it...",
					res.Handle, res.Created, res.Total, keyFingerprint(material))
			}
			var rot map[string]interface{}
			err = ca.change(func(accepted bool) (err error) {
				rot, err = client.RotateKey(ctx, appID, versionID, enclaveID, accepted)
				return err
			})
			if err != nil {
				retry := fmt.Sprintf("apps rotate-key %s %s --enclave %s", appID, versionID, enclaveID)
				if len(ca.accepted) > 0 {
					retry += " " + certAccountArg(ca.accepted)
				}
				return fmt.Errorf("the new key exists but the re-wrap failed (retry with `%s`): %w", retry, err)
			}
			deleteOldKey(cmd, env, client, appID, rot)
			return output.Emit(env.Format, rot, func() output.Table {
				return kvTable(rot, []string{"rotated", "new_handle", "old_handle", "warning"})
			})
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "generate the new key and write your copy to this file (must not exist)")
	cmd.Flags().StringVar(&fromFile, "from-file", "", "bring the new key: a file holding the raw 32 bytes")
	addCertAccountFlag(cmd, &certDomains)
	return cmd
}

func newAppsKeyCreateCmd() *cobra.Command {
	var out, fromFile, versionID, enclave string
	var yes bool
	cmd := &cobra.Command{
		Use:   "create <app> --version <version-id> (--out <file> | --from-file <file>)",
		Short: "Create your app's storage key from material you hold",
		Long: `Creates the storage key of a BYOK app on the vault constellation, before its
first deploy. Either generate a new key (--out writes your copy, 0600, BEFORE
anything is sent, so the vaults never hold a key you do not) or bring your own
32-byte key (--from-file, e.g. from your HSM or 'apps export-key').

The key authorises --version on --enclave (default: the app's enclave); later
versions follow with 'apps versions stage' + 'promote'. Keep the file safe and
offline: it is the only way to recover the app's data and backups if the vaults
are lost.

If the vaults holding the key are lost, the same command with --from-file
re-creates it from your copy on the active vaults, as the key's next
generation. You are shown both groups and asked first (--yes answers), and
the new vaults must run a published Privasys vault release.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (out == "") == (fromFile == "") {
				return fmt.Errorf("give exactly one of --out (generate a new key) or --from-file (bring your own)")
			}
			if versionID == "" {
				return fmt.Errorf("--version <version-id> is required: the key authorises that version")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			material, err := appKeyMaterial(out, fromFile)
			if err != nil {
				return err
			}
			defer zero(material)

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
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			var rehome *api.RehomedFrom
			res, err := secrets.CreateAppKeyInVault(ctx, secrets.VaultCreateParams{
				Sub: sub, Secret: material, Exportable: true, AttToken: attTok,
				MintGrant: func(ctx context.Context, cnf string) (string, secrets.VaultAddressing, error) {
					r, err := client.CreateAppKeyGrant(ctx, appID, cnf, enclave, versionID)
					if err != nil {
						return "", secrets.VaultAddressing{}, err
					}
					if r.RehomedFrom != nil {
						// Asked and checked before any material is sent.
						if err := approveRehome(cmd, env, r, out, keyFingerprint(material), yes); err != nil {
							return "", secrets.VaultAddressing{}, err
						}
						rehome = r.RehomedFrom
					}
					return r.Grant, appKeyAddressing(r), nil
				},
			})
			if pending, ok := api.RehomePending(err); ok {
				// An earlier run put the key on the new vaults but did not
				// record it: only the record is left to make.
				discardUnsentKey(cmd, out)
				rec, rerr := client.ConfirmRehome(ctx, appID, pending, versionID, enclave)
				if rerr != nil {
					return fmt.Errorf("record the re-homed key %s: %w", pending, rerr)
				}
				if !env.Quiet {
					output.Success(cmd.ErrOrStderr(), "Recorded the re-homed key %s, put on the active vaults by an earlier run", pending)
				}
				return output.Emit(env.Format, rec, func() output.Table { return kvTable(rec, []string{"handle", "constellation_id"}) })
			}
			if errors.Is(err, errRehomeRefused) {
				discardUnsentKey(cmd, out)
			}
			if err != nil {
				return err
			}
			if rehome != nil {
				if _, err := client.ConfirmRehome(ctx, appID, res.Handle, versionID, enclave); err != nil {
					return fmt.Errorf("the key is on the active vaults as %s, but recording it failed: %w. Run the same command again to record it", res.Handle, err)
				}
			}
			fp := keyFingerprint(material)
			if !env.Quiet {
				if rehome != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "Re-homed from %s (%s).\n", output.Cell(rehome.Handle), groupLabel(rehome.GroupName, rehome.Group))
				}
				output.Success(cmd.ErrOrStderr(), "Created %s (%d/%d vaults, threshold %d, %s)",
					res.Handle, res.Created, res.Total, res.Threshold, fp)
				if out != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "Your key is in %s. Keep it safe and offline: it is the only way to recover this app's data and backups if the vaults are lost.\n", out)
				}
			}
			result := map[string]interface{}{
				"handle": res.Handle, "fingerprint": fp, "vaults": res.Created, "threshold": res.Threshold,
			}
			if rehome != nil {
				result["rehomed_from"] = rehome
			}
			return output.Emit(env.Format, result, func() output.Table {
				return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: [][]string{
					{"handle", res.Handle},
					{"fingerprint", fp},
					{"vaults", fmt.Sprintf("%d/%d (threshold %d)", res.Created, res.Total, res.Threshold)},
				}}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&out, "out", "", "generate a new key and write your copy to this file (0600; must not exist)")
	f.StringVar(&fromFile, "from-file", "", "bring your own key: a file holding the raw 32 bytes")
	f.StringVar(&versionID, "version", "", "the version the key authorises (its first deploy)")
	f.StringVar(&enclave, "enclave", "", "the enclave the first deploy runs on (default: the app's enclave)")
	f.BoolVar(&yes, "yes", false, "answer yes when the key is re-homed from lost vaults")
	return cmd
}

// appKeyAddressing is where an app key's material goes. For a re-home the
// quotes go to Privasys's attestation server, never one the answer names.
func appKeyAddressing(r *api.AppKeyGrant) secrets.VaultAddressing {
	att := r.Constellation.AttestationServer
	if r.RehomedFrom != nil {
		att = ratls.PrivasysAttServer
	}
	return secrets.VaultAddressing{
		Handle:    r.Handle,
		Endpoints: r.Constellation.Endpoints,
		MRENCLAVE: r.Constellation.MRENCLAVE,
		AttServer: att,
		Threshold: r.Constellation.Threshold,
	}
}

// publishedVaultRelease checks a build against the published vault releases.
var publishedVaultRelease = vaultrelease.Published

// errRehomeRefused: a re-home was not done, and nothing was sent.
var errRehomeRefused = errors.New("the key was not re-homed")

// approveRehome checks and asks before a key is re-created on the active
// vaults because its own are lost: it takes the owner's copy (never a new
// key), the new vaults must run a published Privasys vault release, and the
// owner is shown both groups and asked.
func approveRehome(cmd *cobra.Command, env *Env, r *api.AppKeyGrant, out, fingerprint string, yes bool) error {
	from := r.RehomedFrom
	w := cmd.ErrOrStderr()
	if out != "" {
		return fmt.Errorf("%w: the key's vaults are lost, so it is re-created from your copy: run this with --from-file <your key>, not --out", errRehomeRefused)
	}
	tag, err := publishedVaultRelease(cmd.Context(), r.Constellation.MRENCLAVE)
	if err != nil {
		return fmt.Errorf("%w: %v; nothing was sent", errRehomeRefused, err)
	}
	fmt.Fprintf(w, "The vaults holding this app's key are lost: %s, key %s.\n", groupLabel(from.GroupName, from.Group), output.Cell(from.Handle))
	fmt.Fprintf(w, "Your copy will be put on %s: %d vaults, threshold %d, running %s, as %s.\n",
		groupLabel(r.Constellation.Name, r.Constellation.ID), len(r.Constellation.Endpoints), r.Constellation.Threshold, tag, output.Cell(r.Handle))
	fmt.Fprintln(w, "Each vault is checked against that release with Privasys's attestation server before anything is sent.")
	// A wrong copy would make a key that opens nothing, and move the app's
	// record to it: the owner compares the fingerprint first.
	fmt.Fprintf(w, "Your key file's fingerprint is %s: check it is the one you recorded when the key was created.\n", fingerprint)
	if yes {
		return nil
	}
	ok, err := confirm(cmd, env, "Re-home the key there?")
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: aborted, nothing was sent", errRehomeRefused)
	}
	return nil
}

// groupLabel names a vault group for a person: its name, quoted, and its id.
func groupLabel(name, id string) string {
	n := safeAccountName(name)
	switch {
	case n != "" && id != "":
		return fmt.Sprintf("vault group %q (%s)", n, output.Cell(id))
	case n != "":
		return fmt.Sprintf("vault group %q", n)
	}
	return "vault group " + output.Cell(id)
}

// discardUnsentKey removes a key file this run generated (--out) and never
// sent anywhere, so no unused key is left looking like the app's.
func discardUnsentKey(cmd *cobra.Command, out string) {
	if out == "" {
		return
	}
	if err := os.Remove(out); err == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Removed %s: that new key was never sent.\n", out)
	}
}

// appKeyMaterial generates a new key and writes the owner's copy first, or
// reads the owner's own key.
func appKeyMaterial(out, fromFile string) ([]byte, error) {
	if fromFile != "" {
		b, err := os.ReadFile(fromFile)
		if err != nil {
			return nil, err
		}
		if len(b) != secrets.AppKeySize {
			zero(b)
			return nil, fmt.Errorf("%s holds %d bytes; an app key is the raw %d bytes", fromFile, len(b), secrets.AppKeySize)
		}
		return b, nil
	}
	b := make([]byte, secrets.AppKeySize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		zero(b)
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%s already exists: refusing to overwrite a key file", out)
		}
		return nil, err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		zero(b)
		return nil, fmt.Errorf("write %s: %w", out, werr)
	}
	if warn := restrictKeyFile(out); warn != "" {
		fmt.Fprintln(os.Stderr, "Warning:", warn)
	}
	return b, nil
}

func newAppsKeyBackupPasswordCmd() *cobra.Command {
	var fromFile string
	cmd := &cobra.Command{
		Use:         "backup-password --from-file <key-file>",
		Annotations: rawOutput,
		Short:       "Print the backup repository password derived from your app key",
		Long: `Last-resort recovery without Privasys: prints the password of your app's backup
repository, derived locally from the key you hold:

    hex( HKDF-SHA256(key, salt = none, info = "privasys/backup-repository/v1", 32 bytes) )

With it, stock kopia opens the repository directly (S3 bucket, prefix
apps/<app-id>/), and 'kopia snapshot restore' gets your data back. The password
is printed to stdout and nothing else is sent anywhere.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if fromFile == "" {
				return fmt.Errorf("--from-file <key-file> is required")
			}
			key, err := appKeyMaterial("", fromFile)
			if err != nil {
				return err
			}
			defer zero(key)
			pw, err := backupRepositoryPassword(key)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), pw)
			return nil
		},
	}
	cmd.Flags().StringVar(&fromFile, "from-file", "", "the file holding your raw 32-byte app key")
	return cmd
}

// backupRepositoryPassword mirrors the runtime's backup.RepositoryPassword.
func backupRepositoryPassword(key []byte) (string, error) {
	pw, err := hkdf.Key(sha256.New, key, nil, backupRepositoryInfo, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(pw), nil
}

func keyFingerprint(material []byte) string {
	sum := sha256.Sum256(material)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
