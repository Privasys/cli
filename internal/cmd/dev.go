// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-os-virtual/pkg/localedge"

	"github.com/Privasys/cli/internal/auth"
)

func newDevCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dev",
		Short: "Develop an app locally, behind the platform's own edge rules",
	}
	cmd.AddCommand(newDevRunCmd())
	return cmd
}

func newDevRunCmd() *cobra.Command {
	var (
		manifestPath string
		appURL       string
		listen       string
		as           string
		email        string
		name         string
		anonymous    bool
		roles        []string
	)
	cmd := &cobra.Command{
		Use:         "run",
		Annotations: rawOutput,
		Short:       "Serve a local app as the platform's runtime would",
		Long: `Serves your app, running on this machine, behind the same edge rules the
enclave runtime applies on the platform, so you do not build your own proxy
or security layer for local development. It reads your privasys.json and:

  - serves the declared static and public surfaces in the clear, with the
    platform's request and response header allow-lists, the CORS answer and
    the page security headers you declared (surfaces.security_headers);
  - treats every other route as private, as if it came through a sealed
    session: X-Privasys-Transport: sealed and the identity headers
    (X-Privasys-Sub, -Email, -Name) of your sign-in, or of --as;
  - answers the configure endpoint as on the platform: owner or admin only,
    X-Privasys-Configure-Authorized on a pass, and every other route held
    with a 503 until the first configure call succeeds;
  - checks guarded routes (tools[].x-privasys.auth) against that identity;
  - removes every X-Privasys-* header a client sends.

As on the platform, configure, owner and role(...) routes take their
authority from the caller's platform bearer, not from the session alone:
send any "Authorization: Bearer ..." locally. The edge removes it before the
app, as the runtime does. Requests that another site makes from your browser
never reach a private route.

It refuses a manifest the platform would refuse. It does not attest, seal,
bill, rate-limit or reach vaults: priced routes are served unbilled. It
listens on this machine only.

The identity is your CLI sign-in (privasys auth login), as the app's owner.
--as names another subject without a sign-in; --anonymous asserts none.`,
		Example: `  privasys dev run --manifest privasys.json --app http://127.0.0.1:8080
  privasys dev run --app http://127.0.0.1:3000 --as alice --roles ops
  privasys dev run --app http://127.0.0.1:3000 --anonymous`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			manifest, err := os.ReadFile(manifestPath)
			if err != nil && !(errors.Is(err, os.ErrNotExist) && !cmd.Flags().Changed("manifest")) {
				return fmt.Errorf("read the manifest: %w", err)
			}
			if err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "no privasys.json here: every route is private and nothing is served in the clear")
			}
			app, err := parseLocalAppURL(appURL)
			if err != nil {
				return err
			}
			if err := checkLoopbackListen(listen); err != nil {
				return err
			}
			id, err := devIdentity(cmd, as, email, name, anonymous, roles)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			edge, err := localedge.New(localedge.Config{
				Manifest: manifest,
				App:      app,
				Identity: id,
				Logf: func(format string, a ...any) {
					fmt.Fprintf(out, "%s  %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
				},
			})
			if err != nil {
				return fmt.Errorf("the platform would refuse this app: %w", err)
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Local edge for %s on http://%s\n", app, localURLHost(ln.Addr().String()))
			for _, line := range edge.Summary() {
				fmt.Fprintln(out, "  "+line)
			}
			fmt.Fprintln(out, "  not emulated: attestation, sealing, prices, rate limits, vault keys")

			srv := &http.Server{Handler: edge, ReadHeaderTimeout: 10 * time.Second}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = srv.Shutdown(sctx)
			}()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&manifestPath, "manifest", "privasys.json", "the app's manifest")
	cmd.Flags().StringVar(&appURL, "app", "", "where the app listens, e.g. http://127.0.0.1:8080 (required)")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8787", "where the edge listens (loopback only)")
	cmd.Flags().StringVar(&as, "as", "", "assert this subject instead of your sign-in's")
	cmd.Flags().StringVar(&email, "email", "", "the email to assert (with --as, or to override the sign-in's)")
	cmd.Flags().StringVar(&name, "name", "", "the name to assert (with --as, or to override the sign-in's)")
	cmd.Flags().BoolVar(&anonymous, "anonymous", false, "assert no identity on private routes")
	cmd.Flags().StringSliceVar(&roles, "roles", []string{"owner"}, "the caller's app roles: owner or admin pass configure; any name for role(...) routes; none for no role")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}

// devIdentity is the identity the edge asserts: none, an explicit --as, or
// the CLI's sign-in.
func devIdentity(cmd *cobra.Command, as, email, name string, anonymous bool, roles []string) (*localedge.Identity, error) {
	if anonymous {
		if as != "" {
			return nil, errors.New("--anonymous and --as exclude each other")
		}
		return nil, nil
	}
	var rs []string
	for _, r := range roles {
		if r = strings.TrimSpace(r); r != "" && r != "none" {
			rs = append(rs, r)
		}
	}
	id := &localedge.Identity{Sub: as, Email: email, Name: name, Roles: rs}
	if as != "" {
		if !localedge.ValidSubject(as) {
			return nil, fmt.Errorf("--as %q: a subject is printable ASCII with no space, ; or =", as)
		}
		return id, nil
	}
	env, err := loadEnv(cmd)
	if err != nil {
		return nil, err
	}
	token, err := auth.AccessToken(cmd.Context(), env.Cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("no sign-in to take the identity from (%w); sign in with `privasys auth login`, or pass --as <subject> or --anonymous", err)
	}
	claims, err := auth.Claims(token)
	if err != nil {
		return nil, err
	}
	id.Sub, _ = claims["sub"].(string)
	if !localedge.ValidSubject(id.Sub) {
		return nil, errors.New("the sign-in names no subject the runtime could assert; pass --as <subject>")
	}
	if id.Email == "" {
		id.Email, _ = claims["email"].(string)
	}
	if id.Name == "" {
		id.Name, _ = claims["name"].(string)
	}
	return id, nil
}

func parseLocalAppURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("--app %q: give the app's address, e.g. http://127.0.0.1:8080", raw)
	}
	// The edge sends the app your identity and the configure grant, so the
	// app must be on this machine.
	if h := u.Hostname(); h != "localhost" {
		if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("--app %q: the app must run on this machine (localhost, 127.0.0.1 or [::1]); the edge sends it your identity", raw)
		}
	}
	return u, nil
}

// checkLoopbackListen refuses an address other machines could reach: the
// edge asserts the developer's identity on every private request.
func checkLoopbackListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--listen %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--listen %q: the local edge asserts your identity on private routes, so it listens on loopback only (127.0.0.1 or [::1])", addr)
}

func localURLHost(addr string) string {
	if strings.HasPrefix(addr, "127.0.0.1:") {
		return "localhost:" + strings.TrimPrefix(addr, "127.0.0.1:")
	}
	return addr
}
