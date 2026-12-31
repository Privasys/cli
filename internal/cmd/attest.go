// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/apppolicy"
	"github.com/Privasys/cli/internal/apptarget"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
)

const defaultAttServer = ratls.PrivasysAttServer

// newAttestCmd builds `attest`, which is always client-side: the CLI connects
// to the enclave over RA-TLS, challenges it with a fresh nonce, and verifies
// the quote against the attestation server. There is no control-plane path —
// attestation is the client's job, not something to be told by a proxy.
func newAttestCmd() *cobra.Command {
	var outDir, host, attServer, mr string
	var allowedPlatforms []string
	var noChallenge, showExt bool
	cmd := &cobra.Command{
		Use:   "attest <app>",
		Short: "Verify an app's enclave: fresh challenge, quote and measurement",
		Long: `Connects to the app's enclave over RA-TLS (through the gateway's L4 splice),
challenges it with a fresh nonce, and verifies the quote against the attestation
server. The evidence is obtained after the handshake (RA-TLS v2); challenge mode
binds it to this connection.

It then checks that the enclave is this app, as "apps call" does before it sends
anything: the host's recorded measurement, the app id and the running version's
code hash. That comparison is with the platform's own records, so it shows you reached the
app the platform says it runs. To check without relying on those records, pin a
measurement you know yourself (--mr). With --host nothing is asked of the
platform: only the quote and what you pin yourself are checked.

"privasys attest" and "privasys apps attest" are the same command.

  --host         enclave gateway FQDN (default: resolved from the app)
  --no-challenge use deterministic mode instead of a fresh challenge
  --att-server   attestation server verify endpoint (https). Your Privasys token
                 goes only to the default one; another server gets none.
  --mr           the measurement you expect, as the "mr" row prints it:
                   sgx:<mrenclave>              Intel SGX
                   tdx:<mrtd>:<rtmr1>:<rtmr2>   Intel TDX
                   snp:<measurement>            AMD SEV-SNP
                 An enclave of another type does not match. The three TDX values
                 go together: RTMR2 covers the OS image, but only the firmware
                 (MRTD) and boot loader (RTMR1) make it trustworthy.
  --allowed-platform    pin the physical machine(s) the evidence may come from
                 (hex platform id as printed in the "platform" row; repeatable)
  --extensions   print the certificate's OID extensions
  --out <dir>    dump artifacts: attestation.json, certificate.pem, quote.bin`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			// An empty --mr (an unset variable in a script) is not "no --mr".
			if cmd.Flags().Changed("mr") {
				if _, err := ratls.ParseMeasurement(mr); err != nil {
					return ratls.Refused("--mr: %w", err)
				}
			}

			// Resolve the enclave gateway hostname. --host bypasses the control
			// plane entirely; otherwise we read the app's hostname from the
			// registry (metadata only — the verification is still client-side).
			serverName := host
			// The policy the platform holds, for comparison with the one the
			// app advertises. Best-effort: with --host there is no app to ask
			// about, and an app with no approved policy simply has none.
			var storedPolicySeq uint64
			var storedPolicyDigest string
			var pin *ratls.AppPin
			if serverName == "" {
				client, err := apiClient(cmd, env)
				if err != nil {
					return err
				}
				appID, err := resolveAppID(ctx, client, args[0])
				if err != nil {
					return err
				}
				app, err := client.GetApp(ctx, appID)
				if err != nil {
					return err
				}
				serverName, pin, err = apptarget.Resolve(ctx, client, app, appID)
				if err != nil {
					return err
				}
				storedPolicySeq, storedPolicyDigest = apppolicy.Stored(ctx, client, appID)
			}

			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			var nonce []byte
			if !noChallenge {
				nonce = ratls.NewNonce()
			}
			res, err := ratls.Verify(ctx, ratls.Params{
				Host: serverName, Port: 443, ServerName: serverName,
				Challenge: nonce, AttServerURL: attServer, AttServerTok: attTok,
				Pin: pin, ExpectMR: mr, AllowedPlatformIDs: allowedPlatforms,
				DevImages: config.IsTestEndpoint(env.Cfg.Endpoint),
			})
			if err != nil {
				return err
			}

			if outDir != "" {
				if err := dumpDirect(outDir, res); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Wrote attestation artifacts to %s\n", outDir)
			}

			if env.Format == "json" || env.Format == "yaml" {
				if err := output.Emit(env.Format, res, nil); err != nil {
					return err
				}
			} else {
				_ = output.Emit("table", nil, func() output.Table { return directTable(res) })
				if showExt && len(res.CustomOIDs) > 0 {
					fmt.Println()
					_ = output.Emit("table", nil, func() output.Table { return oidTable(res) })
				}
				// Which owner-approved policy this app is enforcing, and
				// whether it is the one its owner last approved.
				att, ok := apppolicy.FromResult(res)
				w := cmd.OutOrStdout()
				fmt.Fprintln(w)
				fmt.Fprintln(w, apppolicy.Status(att, ok, storedPolicySeq, storedPolicyDigest))
				if res.Verified && res.AppChecked {
					output.Success(w, "%s runs in a genuine enclave, and it is the version the platform says", args[0])
				} else if res.Verified {
					output.Success(w, "%s is a genuine enclave; which app it runs was not checked", serverName)
				}
			}
			if !res.Verified {
				// A refusal, whatever the reason says: exit code 1.
				return ratls.Refused("attestation NOT verified: %s", res.VerifyError)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "enclave gateway FQDN (default: resolved from the app)")
	cmd.Flags().BoolVar(&noChallenge, "no-challenge", false, "use deterministic mode instead of a fresh challenge")
	cmd.Flags().StringVar(&attServer, "att-server", defaultAttServer, "an attestation server that must also confirm the quote; Privasys's always does")
	cmd.Flags().StringVar(&mr, "mr", "", "the measurement you expect, as the \"mr\" row prints it (sgx:…, tdx:…:…:… or snp:…)")
	cmd.Flags().StringArrayVar(&allowedPlatforms, "allowed-platform", nil, "pin the physical machine(s) the evidence may come from (hex platform id; repeatable)")
	cmd.Flags().BoolVar(&showExt, "extensions", false, "print the certificate's OID extensions")
	cmd.Flags().StringVar(&outDir, "out", "", "directory to dump attestation artifacts into")
	return cmd
}

func directTable(r *ratls.Result) output.Table {
	rows := [][]string{
		{"host", r.Host},
		{"tls", r.TLSVersion + " " + r.CipherSuite},
	}
	if r.KeyExchangeGroup != "" {
		rows = append(rows, []string{"key exchange", r.KeyExchangeGroup})
	}
	if r.TestPlatformAccepted {
		rows = append(rows, []string{"platform", "test platform accepted"})
	}
	rows = append(rows, [][]string{
		{"quote type", r.QuoteType},
		{"challenged", fmt.Sprintf("%t", r.Challenged)},
		{"pubkey_sha256", r.PubKeySHA256},
	}...)
	if r.QuoteStatus != "" {
		rows = append(rows, []string{"quote status", r.QuoteStatus})
	}
	rows = append(rows, measurementRows(r.Measurement)...)
	if r.KeyExportable != "" {
		rows = append(rows, []string{"key exportable", r.KeyExportable})
	}
	if r.DevBuild {
		rows = append(rows, []string{"build", "development (OID 5.4.11): never pin, not production"})
	}
	if r.PlatformID != "" {
		platform := r.PlatformID
		if r.PlatformInstanceID != "" && r.PPID != "" {
			platform += " (instance id; ppid " + r.PPID + ")"
		}
		if r.PlatformFromQuote {
			platform += " [read from the quote]"
		}
		rows = append(rows, []string{"platform", platform})
	}
	if r.GPU != nil {
		gpu := "H100 CC verified"
		if !r.GPU.Verified {
			gpu = "NOT verified"
		}
		if r.GPU.CCEnvironment != "" {
			gpu += " (" + r.GPU.CCEnvironment + ")"
		}
		if !r.GPU.MeasurementsVerified {
			gpu += ", measurements unverified"
		}
		rows = append(rows, []string{"gpu", gpu})
		if r.GPU.Driver != "" {
			rows = append(rows, []string{"gpu driver/vbios", r.GPU.Driver + " / " + r.GPU.VBIOS})
		}
		if r.GPU.UUID != "" {
			rows = append(rows, []string{"gpu uuid", r.GPU.UUID})
		}
	}
	if r.Verified {
		app := "measurement, app id and code match the running deployment"
		if !r.AppChecked {
			app = "not checked (--host): the quote does not say which app this is"
		}
		rows = append(rows, []string{"app", app})
	}
	rows = append(rows, []string{"VERIFIED", fmt.Sprintf("%t", r.Verified)})
	if r.VerifyError != "" {
		rows = append(rows, []string{"error", r.VerifyError})
	}
	return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: rows}
}

// measurementRows are the registers of the enclave's type, then the whole
// measurement as --mr takes it.
func measurementRows(m *ratls.MeasurementInfo) [][]string {
	if m == nil {
		return nil
	}
	note := ""
	if !m.Verified {
		note = " [unverified]"
	}
	var rows [][]string
	for _, r := range [][2]string{{"mrenclave", m.MRENCLAVE}, {"mrtd", m.MRTD}, {"rtmr1", m.RTMR1}, {"rtmr2", m.RTMR2}, {"measurement", m.Measurement}, {"mr", m.MR}} {
		if r[1] != "" {
			rows = append(rows, []string{r[0], r[1] + note})
		}
	}
	return rows
}

func oidTable(r *ratls.Result) output.Table {
	rows := make([][]string, 0, len(r.CustomOIDs))
	for _, o := range r.CustomOIDs {
		value := o.ValueHex
		if o.OID == ratls.OIDNetworkEgress {
			// UTF-8 text, shown as text.
			if b, err := hex.DecodeString(o.ValueHex); err == nil {
				value = strconv.Quote(string(b))
			}
		}
		rows = append(rows, []string{o.OID, o.Label, value})
	}
	return output.Table{Headers: []string{"OID", "LABEL", "VALUE (hex, or quoted text)"}, Rows: rows}
}

func dumpDirect(dir string, r *ratls.Result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "attestation.json"), b, 0o600); err != nil {
		return err
	}
	if r.CertPEM != "" {
		if err := os.WriteFile(filepath.Join(dir, "certificate.pem"), []byte(r.CertPEM), 0o600); err != nil {
			return err
		}
	}
	if len(r.QuoteRaw) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "quote.bin"), r.QuoteRaw, 0o600); err != nil {
			return err
		}
	}
	return nil
}
