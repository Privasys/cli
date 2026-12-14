// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/apptarget"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
	"github.com/Privasys/cli/internal/secrets"
)

// genesisPath is the attribute verifier's owner-only genesis route.
const genesisPath = "/vault/genesis"

// genesisMinLeft is the least time a statement must have left for an
// approval to be asked for it: the owner needs time to approve.
const genesisMinLeft = 90 * time.Second

func newAppsVaultGenesisCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "vault-genesis <app>",
		Short: "Approve the attribute verifier's first creation of its vault keys",
		Long: `Before an attribute verifier creates its keys and anchors on the vaults for
the first time, it waits for its owner's approval of a genesis statement: the
keys it will create, the vault group exactly as it dialled it, and its own
release. This command shows that statement and asks for the approval.

It reads the statement from the app over attested RA-TLS (the route is
owner-only), recomputes its digest here, and reads each vault's identity over
its own pinned RA-TLS connection: every vault must be the member the statement
names, on the statement's build, which must be a published vault release. It
then asks for your approval in the Privasys Wallet, bound to that digest, and
gives the approval to the app. Nothing pending is not an error.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			return vaultGenesis(cmd, env, client, appID, yes)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask before asking for the approval")
	return cmd
}

func vaultGenesis(cmd *cobra.Command, env *Env, client *api.Client, appID string, yes bool) error {
	ctx := cmd.Context()
	errOut := cmd.ErrOrStderr()
	app, err := client.GetApp(ctx, appID)
	if err != nil {
		return err
	}
	if appType(app) != "container" {
		return errors.New("vault-genesis is for an attribute verifier, a container app")
	}
	// The owner's token goes only where the runtime verifies it: the route
	// must be owner-guarded in the app's measured manifest.
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if !ratls.PlatformTokenGated(app, m, genesisPath) {
			return fmt.Errorf("the app's manifest does not guard %s %s for its owner, so your token is not sent to it; nothing was asked", m, genesisPath)
		}
	}
	host, pin, err := apptarget.Resolve(ctx, client, app, appID)
	if err != nil {
		return err
	}
	bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
	if err != nil {
		return err
	}
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	call := func(method string, body []byte) (int, []byte, error) {
		var buf bytes.Buffer
		status, err := ratls.Call(ctx, ratls.CallParams{
			Host: host, ServerName: host, AppName: output.Str(app, "name"), AppType: "container",
			Path: genesisPath, Method: method, Body: body, AppToken: bearer, Challenge: ratls.NewNonce(),
			AttServerURL: defaultAttServer, AttServerTok: attTok, Pin: pin,
			DevImages: config.IsTestEndpoint(env.Cfg.Endpoint),
		}, &buf)
		return status, buf.Bytes(), err
	}

	status, body, err := call(http.MethodGet, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		fmt.Fprintln(errOut, "No genesis is pending on this app.")
		return nil
	}
	if status != http.StatusOK {
		return fmt.Errorf("the app answered %d: %s", status, appError(body))
	}
	p, err := secrets.ParseGenesis(body, appID)
	if err != nil {
		return err
	}
	s := p.Statement
	left := time.Until(time.Unix(s.Exp, 0))
	if left < genesisMinLeft {
		return fmt.Errorf("the statement expires in %s, too soon to approve; the verifier makes a new one when it restarts its genesis", left.Round(time.Second))
	}

	// Every vault, over its own pinned connection: the member the statement
	// names at that endpoint, on the statement's build (a published release,
	// checked before the dial).
	ids, err := secrets.ConstellationIdentities(ctx, s.Endpoints(), s.MRENCLAVE, defaultAttServer, attTok)
	if err != nil {
		return fmt.Errorf("read the statement's vaults: %w", err)
	}
	if err := secrets.CheckGenesisIdentities(s, ids); err != nil {
		return err
	}

	rows := [][]string{
		{"app", s.AppID},
		{"image (4.2)", s.ImageDigest},
		{"vault build", s.MRENCLAVE},
		{"vault group", s.ConstellationID},
		{"expires", time.Unix(s.Exp, 0).UTC().Format(time.RFC3339)},
		{"statement digest", p.Target},
	}
	for _, h := range s.Handles {
		rows = append(rows, []string{"creates key", h})
	}
	for _, m := range s.Members {
		rows = append(rows, []string{"vault", m.Endpoint + " (" + m.MemberID[:16] + ")"})
	}
	if err := output.Emit(env.Format, map[string]any{"genesis": s, "target": p.Target},
		func() output.Table { return output.Table{Headers: []string{"GENESIS", ""}, Rows: rows} }); err != nil {
		return err
	}
	if !yes {
		ok, cErr := confirm(cmd, env, fmt.Sprintf("Approve the creation of %d keys on these %d vaults?", len(s.Handles), len(s.Members)))
		if cErr != nil {
			return cErr
		}
		if !ok {
			return fmt.Errorf("aborted")
		}
	}

	// The approval ends no later than the statement: the verifier refuses a
	// later one.
	ttl := int64(left/time.Second) - 15
	if ttl > 300 {
		ttl = 300
	}
	actx := withCardName(map[string]string{
		"summary": fmt.Sprintf("Create the attribute verifier's %d keys on %d vaults (statement %s)", len(s.Handles), len(s.Members), p.Target[:16]),
		"change":  "first creation of the attribute verifier's keys",
		"app_id":  strings.ReplaceAll(s.AppID, "-", ""),
	}, "attribute verifier "+output.Str(app, "name"))
	a, err := secrets.GenesisApproval(p, ids, env.Cfg.PlatformAudience(), ttl, actx)
	if err != nil {
		return err
	}
	tok, err := secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, a, secrets.OpenBrowser, errOut)
	if errors.Is(err, secrets.ErrDeclined) {
		return fmt.Errorf("%w: nothing was approved", err)
	}
	if err != nil {
		return err
	}
	return postGenesisToken(ctx, call, tok, errOut)
}

// postGenesisToken gives the approval to the app.
func postGenesisToken(_ context.Context, call func(string, []byte) (int, []byte, error), tok string, errOut interface{ Write([]byte) (int, error) }) error {
	b, err := json.Marshal(map[string]string{"token": tok})
	if err != nil {
		return err
	}
	status, body, err := call(http.MethodPost, b)
	if err != nil {
		return fmt.Errorf("approved, but the approval could not be given to the app: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("the app refused the approval (%d): %s", status, appError(body))
	}
	fmt.Fprintln(errOut, "Approved: the verifier creates its keys now.")
	return nil
}

// appError is the "error" field of a small JSON body, or a short note.
func appError(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	if len(body) > 200 {
		body = body[:200]
	}
	return strings.TrimSpace(string(body))
}
