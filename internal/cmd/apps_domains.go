package cmd

// Adopter hostnames in front of an app.
//
// An app can be reached at its owner's own hostname, in direct mode only: the
// gateway passes the connection through and the enclave presents its own
// certificate, so only the app's code sees the traffic. Direct mode needs the
// name in the app's signed policy (apps policy approve --domains) and a CAA
// record pinning the enclave's ACME account; switching prints that record when
// it is missing. A claim that is not direct yet is served nowhere (the platform
// still calls its mode "alias").

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
)

func newAppsDomainsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domains",
		Short: "Your own hostnames in front of the app, with TLS that ends in the enclave",
		Long: `Claims your own hostnames for an app, lists them and switches them on.

A hostname is served in direct mode: the gateway passes the connection
through, and the enclave presents its own Let's Encrypt certificate, whose key
never leaves it. Until it is switched to direct, a claimed hostname is not
served.

Direct mode needs the hostname in the app's signed policy
(privasys apps policy approve <app> --domains <host>) and a CAA record that
pins issuance to the enclave's ACME account. Point the hostname at the platform
with an A record: a CAA record cannot sit beside a CNAME.`,
	}
	cmd.AddCommand(newAppsDomainsListCmd(), newAppsDomainsAddCmd(), newAppsDomainsVerifyCmd(),
		newAppsDomainsRemoveCmd(), newAppsDomainsModeCmd())
	return cmd
}

func newAppsDomainsListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list <app>",
		Short: "List the app's hostnames, their mode and the CAA record direct mode needs",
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
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			out, err := client.ListAppDomains(cmd.Context(), appID)
			if err != nil {
				return err
			}
			if structured(env.Format) {
				return output.Emit(env.Format, out, nil)
			}
			return showDomains(cmd, env, out, net.DefaultResolver.LookupHost)
		},
	}
}

// showDomains is the list for a person: the platform's own name, the app's
// hostnames, and the CAA record of each one the enclave has a certificate account
// for. It is shown after the certificate is issued too: a new app key changes the
// account, and the renewal then needs the new record.
//
// A name that is not direct yet comes with the record that points it here.
func showDomains(cmd *cobra.Command, env *Env, out map[string]interface{}, lookup hostLookup) error {
	rows := [][]string{{output.Str(out, "platform_host"), "live", "platform", ""}}
	var records, pointers []string
	list, _ := out["domains"].([]interface{})
	for _, d := range list {
		m, _ := d.(map[string]interface{})
		direct, _ := m["direct"].(map[string]interface{})
		rows = append(rows, []string{output.Str(m, "hostname"), output.Str(m, "status"), domainModeLabel(output.Str(m, "mode")), output.Ago(output.Str(direct, "not_after"))})
		if rec := output.Str(direct, "caa_record"); rec != "" {
			records = append(records, output.Cell(rec))
		}
		if output.Str(m, "mode") != "direct" {
			pointers = append(pointers, addressRecords(cmd.Context(), lookup, output.Str(m, "hostname"), gatewayHost(m))...)
		}
	}
	if err := output.Emit(env.Format, nil, func() output.Table {
		return output.Table{Headers: []string{"HOSTNAME", "STATUS", "MODE", "CERTIFICATE ENDS"}, Rows: rows}
	}); err != nil {
		return err
	}
	if len(records) > 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "\nDirect mode needs these CAA records, also to renew the certificate:")
		for _, r := range records {
			fmt.Fprintln(cmd.OutOrStdout(), "  "+r)
		}
		fmt.Fprintln(cmd.OutOrStdout(), caaScopeNote)
	}
	if len(pointers) > 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "\nNot served yet. These records point the names at the platform:")
		for _, r := range pointers {
			fmt.Fprintln(cmd.OutOrStdout(), "  "+r)
		}
	}
	return nil
}

const caaScopeNote = "The CAA record of a hostname also applies to every name under it that has no CAA record of its own."

// domainModeLabel is a claim's mode for a person: one that was never switched to
// direct is served nowhere.
func domainModeLabel(mode string) string {
	if mode == "alias" {
		return "not served yet"
	}
	return mode
}

// hostLookup resolves a host to its addresses.
type hostLookup func(ctx context.Context, host string) ([]string, error)

// gatewayHost is the host whose addresses a claimed name must carry.
func gatewayHost(claim map[string]interface{}) string {
	dns, _ := claim["dns"].(map[string]interface{})
	if t := output.Str(dns, "a_target"); t != "" {
		return t
	}
	return output.Str(dns, "cname_target") // an older control plane
}

// sharedIPv4 is carrier and overlay networks' own range (RFC 6598).
var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func publicIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedIPv4.Contains(ip)
}

// addressRecords are the A records that point host at the gateway, which has no
// IPv6 address: an IPv6 answer was made by this network (NAT64), and so may be an
// IPv4 one that is not public. Neither belongs in public DNS. When no address is
// left, the record names where to find it.
func addressRecords(ctx context.Context, lookup hostLookup, host, gateway string) []string {
	if gateway == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, _ := lookup(ctx, gateway)
	var recs []string
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && publicIPv4(ip) {
			recs = append(recs, fmt.Sprintf("%s.  A  %s", output.Cell(host), ip))
		}
	}
	if len(recs) == 0 {
		recs = append(recs, fmt.Sprintf("%s.  A  <the address of %s>", output.Cell(host), output.Cell(gateway)))
	}
	return recs
}

func newAppsDomainsModeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "mode <app> <hostname> direct",
		Short: "Switch a claimed hostname to direct: the enclave serves it with its own certificate",
		Long: `Switches a claimed hostname to direct mode: its TLS ends in the enclave. To take
a hostname out of service, use 'apps domains remove'.

Switching checks that the hostname is proven, in the app's signed
policy, and covered by a CAA record pinning the enclave's ACME account. The
name then goes through direct-pending while the enclave obtains its
certificate, and becomes direct once the enclave serves it.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := strings.ToLower(args[2])
			if mode == "alias" {
				return usagef("alias mode was removed: a hostname is served by the enclave itself, in direct mode. To stop serving it, use 'privasys apps domains remove'")
			}
			if mode != "direct" {
				return usagef("the mode must be direct, not %q", args[2])
			}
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
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(args[1])), ".")
			out, err := client.SetAppDomainMode(cmd.Context(), appID, host, mode)
			if err != nil {
				return domainModeError(cmd, err)
			}
			if structured(env.Format) {
				return output.Emit(env.Format, out, nil)
			}
			got, _ := out["mode"].(string)
			if got == "direct-pending" {
				fmt.Fprintf(cmd.OutOrStdout(), "%s is direct-pending.\n", host)
				fmt.Fprintln(cmd.OutOrStdout(), "Next: the gateway now passes the certificate challenge to the enclave, which")
				fmt.Fprintln(cmd.OutOrStdout(), "obtains its own certificate, usually within a few minutes. The control plane")
				fmt.Fprintln(cmd.OutOrStdout(), "checks every minute and switches the name to direct once the enclave serves it.")
				fmt.Fprintf(cmd.OutOrStdout(), "Follow it with: privasys apps domains list %s\n", args[0])
				return nil
			}
			return emitDone(cmd, env, out, "%s is %s", host, got)
		},
	}
}

// domainModeError turns a refused switch into its message, printing the CAA
// record to publish when that is what is missing.
func domainModeError(cmd *cobra.Command, err error) error {
	var se *api.StatusError
	if !errors.As(err, &se) {
		return err
	}
	var body struct {
		Error     string `json:"error"`
		CAARecord string `json:"caa_record"`
	}
	if se.Decode(&body) != nil || body.Error == "" {
		return err
	}
	if body.CAARecord != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Publish this CAA record, then switch again:")
		fmt.Fprintln(cmd.ErrOrStderr(), "  "+output.Cell(body.CAARecord))
		fmt.Fprintln(cmd.ErrOrStderr(), caaScopeNote)
	}
	return errors.New(body.Error)
}

func newAppsDomainsAddCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "add <app> <hostname>",
		Short: "Claim one of your hostnames for the app and print the DNS records it needs",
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
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			host := normaliseDomainArg(args[1])
			out, err := client.AddAppDomain(cmd.Context(), appID, host)
			if err != nil {
				return domainModeError(cmd, err)
			}
			if structured(env.Format) {
				return output.Emit(env.Format, out, nil)
			}
			dns, _ := out["dns"].(map[string]interface{})
			txtName, _ := dns["txt_name"].(string)
			txtValue, _ := dns["txt_value"].(string)
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s is claimed. Publish these DNS records:\n\n", host)
			fmt.Fprintf(w, "  %s.  TXT    %q   (proves the name is yours)\n", txtName, txtValue)
			for _, r := range addressRecords(cmd.Context(), net.DefaultResolver.LookupHost, host, gatewayHost(out)) {
				fmt.Fprintf(w, "  %s   (points it at the platform)\n", r)
			}
			fmt.Fprintln(w)
			fmt.Fprintln(w, "Do not use a CNAME: the name also needs a CAA record, which cannot sit beside")
			fmt.Fprintln(w, "one. privasys apps domains list prints the CAA record once the hostname is in the")
			fmt.Fprintln(w, "app's signed policy.")
			fmt.Fprintf(w, "\nThen: privasys apps domains verify %s %s\n", args[0], host)
			return nil
		},
	}
}

func newAppsDomainsVerifyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify <app> <hostname>",
		Short: "Check a claimed hostname's TXT proof now",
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
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			host := normaliseDomainArg(args[1])
			id, err := domainClaimID(cmd, client, appID, host)
			if err != nil {
				return err
			}
			out, err := client.VerifyAppDomain(cmd.Context(), appID, id)
			if err != nil {
				return domainModeError(cmd, err)
			}
			status, _ := out["status"].(string)
			if structured(env.Format) || status == "live" {
				if output.Str(out, "mode") == "direct" {
					return emitDone(cmd, env, out, "%s is proven", host)
				}
				return emitDone(cmd, env, out, "%s is proven. It is served once you switch it: privasys apps domains mode %s %s direct", host, args[0], host)
			}
			msg, _ := out["error"].(string)
			if msg == "" {
				msg = "the TXT record was not found yet; DNS changes can take a few minutes"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s is %s: %s\n", host, output.Cell(status), output.Cell(msg))
			return nil
		},
	}
}

func newAppsDomainsRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <app> <hostname>",
		Short: "Release a claimed hostname; the app stops answering on it",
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
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			host := normaliseDomainArg(args[1])
			id, err := domainClaimID(cmd, client, appID, host)
			if err != nil {
				return err
			}
			if err := client.DeleteAppDomain(cmd.Context(), appID, id); err != nil {
				return domainModeError(cmd, err)
			}
			return emitDone(cmd, env, map[string]interface{}{"status": "released", "hostname": host},
				"%s is released. If it was in the app's signed policy, approve a policy without it:\n  privasys apps policy approve %s --domains <the rest>  (or --clear-domains)", host, args[0])
		},
	}
}

func normaliseDomainArg(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// domainClaimID finds the id of an app's claim on host.
func domainClaimID(cmd *cobra.Command, client *api.Client, appID, host string) (string, error) {
	out, err := client.ListAppDomains(cmd.Context(), appID)
	if err != nil {
		return "", err
	}
	return claimIDFrom(out, host)
}

func claimIDFrom(list map[string]interface{}, host string) (string, error) {
	domains, _ := list["domains"].([]interface{})
	for _, d := range domains {
		m, _ := d.(map[string]interface{})
		if h, _ := m["hostname"].(string); strings.EqualFold(h, host) {
			if id, _ := m["id"].(string); id != "" {
				return id, nil
			}
		}
	}
	return "", notFoundf("the app has no claim on %s (see privasys apps domains list)", host)
}
