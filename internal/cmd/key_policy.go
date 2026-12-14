// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
	"github.com/Privasys/cli/internal/secrets"
)

func newKeyPolicyCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "key-policy",
		Short: "Show or change the policy of a key you own directly on its vaults",
		Long: `For keys the platform has no command for, such as a machine's data key or
an app's registry credential: the change is made on the key's vaults
themselves, with your approval in the Privasys Wallet when the key's policy
asks for it. The approval goes to the vaults only, never to the control plane.

Every vault must hold the same policy before anything changes. After the
change each vault is read back. If some vaults took it and others did not,
running the same command again finishes the change on the others only.`,
	}
	c.AddCommand(newKeyPolicyShowCmd(), newKeyPolicyRetireRuntimeCmd(), newKeyPolicyTCBCmd(), newKeyPolicyAddHolderCmd(), newKeyPolicyRemoveHolderCmd(),
		newKeyPolicyAddCredentialCmd())
	addApprovalProofFlag(c, true)
	return c
}

func newKeyPolicyRetireRuntimeCmd() *cobra.Command {
	var enclaveID, host, mrtd, rtmr1, rtmr2 string
	var yes bool
	cmd := &cobra.Command{
		Use:   "retire-runtime <key-handle> --enclave <id> --host <fqdn> --mrtd <hex> --rtmr1 <hex> --rtmr2 <hex>",
		Short: "Stop releasing a key to an older machine runtime",
		Long: `Removes every profile of the key on the runtime named by --mrtd, --rtmr1 and
--rtmr2, whatever build it names.

The runtime the machine runs now is never removed. It is read from the
machine's own attestation (a fresh RA-TLS quote from --host, verified) and from
the control plane's record for --enclave; they must agree.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r := secrets.Runtime{MRTD: mrtd, RTMR1: rtmr1, RTMR2: rtmr2}
			if !r.Complete() || enclaveID == "" || host == "" {
				return fmt.Errorf("pass --enclave, --host, --mrtd, --rtmr1 and --rtmr2")
			}
			env, client, err := keyPolicyEnv(cmd)
			if err != nil {
				return err
			}
			handle := args[0]
			// The machine whose runtime is protected must be the one this key is
			// for: the attested host must carry the workload id the key pins, and
			// a machine's data key is named after its enclave.
			precheck := func(current json.RawMessage) error {
				id, err := secrets.KeyWorkloadID(current)
				if err != nil {
					return err
				}
				if strings.Contains(handle, "/manager/data/") && !strings.Contains(handle, "/"+strings.ReplaceAll(strings.ToLower(enclaveID), "-", "")+"/manager/data/") {
					return fmt.Errorf("%s is not the data key of enclave %s", handle, enclaveID)
				}
				running, oids, err := runningRuntime(cmd, env, client, enclaveID, host)
				if err != nil {
					return err
				}
				// A machine's manager leaf names its enclave in OID 1.3 (the
				// same 16 bytes its data key pins in 4.1); an app's leaf names
				// the app in 4.1.
				bindOID := secrets.OIDWorkloadID
				if strings.Contains(handle, "/manager/data/") {
					bindOID = secrets.OIDEnclaveInstanceID
				}
				if !secrets.CertCarries(oids, bindOID, id) {
					return fmt.Errorf("%s does not attest the workload this key is for (%s); nothing was changed", host, id)
				}
				if running.Equal(r) {
					return fmt.Errorf("that is the runtime the machine runs now; it cannot be retired")
				}
				return nil
			}
			summary := "Stop releasing this key to the machine runtime with RTMR1 " + truncHex(rtmr1)
			return directKeyPolicyChange(cmd, env, client, handle, summary, yes,
				func(cur json.RawMessage) (json.RawMessage, error) { return secrets.ExpectRetireRuntime(cur, r) }, precheck)
		},
	}
	cmd.Flags().StringVar(&enclaveID, "enclave", "", "the machine's enclave id (its recorded measurement)")
	cmd.Flags().StringVar(&host, "host", "", "a host served by that machine, to read its live attestation")
	cmd.Flags().StringVar(&mrtd, "mrtd", "", "the runtime's MRTD (hex)")
	cmd.Flags().StringVar(&rtmr1, "rtmr1", "", "the runtime's RTMR1 (hex)")
	cmd.Flags().StringVar(&rtmr2, "rtmr2", "", "the runtime's RTMR2 (hex)")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

func newKeyPolicyTCBCmd() *cobra.Command {
	var accept []string
	var strict, yes bool
	cmd := &cobra.Command{
		Use:   "tcb-policy <key-handle> (--accept <status> ... | --strict)",
		Short: "Set which Intel TCB statuses may unlock a key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strict == (len(accept) > 0) {
				return fmt.Errorf("pass either --strict or one or more --accept <status>")
			}
			statuses := []string{}
			if !strict {
				statuses = accept
			}
			env, client, err := keyPolicyEnv(cmd)
			if err != nil {
				return err
			}
			summary := "Accept only the TCB floor for this key"
			if !strict {
				summary = "Accept the TCB floor plus " + strings.Join(statuses, ", ") + " for this key"
			}
			return directKeyPolicyChange(cmd, env, client, args[0], summary, yes,
				func(cur json.RawMessage) (json.RawMessage, error) { return secrets.ExpectTCBPolicy(cur, statuses) }, nil)
		},
	}
	cmd.Flags().StringArrayVar(&accept, "accept", nil, "a TCB status to accept beyond the floor (repeatable)")
	cmd.Flags().BoolVar(&strict, "strict", false, "accept only the floor (UpToDate, SWHardeningNeeded)")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

func keyPolicyEnv(cmd *cobra.Command) (*Env, *api.Client, error) {
	env, err := loadEnv(cmd)
	if err != nil {
		return nil, nil, err
	}
	client, err := apiClient(cmd, env)
	return env, client, err
}

// runningRuntime is the runtime the machine runs now: from a fresh, verified
// RA-TLS quote of a host it serves, which must agree with the control plane's
// record of the machine.
func runningRuntime(cmd *cobra.Command, env *Env, client *api.Client, enclaveID, host string) (secrets.Runtime, map[string]string, error) {
	ctx := cmd.Context()
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	res, err := ratls.Verify(ctx, ratls.Params{Host: host, ServerName: host, Challenge: ratls.NewNonce(),
		AttServerURL: defaultAttServer, AttServerTok: attTok, DevImages: config.IsTestEndpoint(env.Cfg.Endpoint)})
	if err != nil {
		return secrets.Runtime{}, nil, fmt.Errorf("attest %s: %w", host, err)
	}
	if !res.Verified {
		return secrets.Runtime{}, nil, fmt.Errorf("the attestation of %s did not verify: %s", host, res.VerifyError)
	}
	live, err := secrets.TDXRuntime(res.QuoteRaw)
	if err != nil {
		return secrets.Runtime{}, nil, fmt.Errorf("the quote of %s: %w", host, err)
	}
	rec, err := client.EnclaveMeasurements(ctx, enclaveID)
	if err != nil {
		return secrets.Runtime{}, nil, fmt.Errorf("the recorded measurement of %s: %w", enclaveID, err)
	}
	if !live.Equal(secrets.Runtime{MRTD: rec.MRTD, RTMR1: rec.RTMR1, RTMR2: rec.RTMR2}) {
		return secrets.Runtime{}, nil, errors.New("the machine's live attestation and its recorded measurement differ: the machine was rolled since the record, or the record is stale; nothing was changed")
	}
	oids := map[string]string{}
	for _, o := range res.CustomOIDs {
		oids[o.OID] = o.ValueHex
	}
	return live, oids, nil
}

// directKeyPolicyChange finds the key's vaults, plans the change from what
// every vault holds, takes the approval the key's rule asks for, applies it
// on the vaults that need it, and reads every vault back.
func directKeyPolicyChange(cmd *cobra.Command, env *Env, client *api.Client, handle, summary string, yes bool,
	expect func(json.RawMessage) (json.RawMessage, error), precheck func(json.RawMessage) error, opts ...directOption) error {
	ctx, err := approvalProofContext(cmd)
	if err != nil {
		return err
	}
	cmd.SetContext(ctx)
	errOut := cmd.ErrOrStderr()
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	home, err := findKeyVaults(ctx, env, client, handle, attTok)
	if err != nil {
		return err
	}
	if err := home.mayChange(); err != nil {
		return err
	}
	dir, audience, vaultTok, members := home.dir, home.audience, home.vaultTok, home.members
	canon := secrets.VaultCanonicaliser(dir, vaultTok, attTok)
	plan, err := secrets.PlanDirectChange(ctx, members, expect, canon)
	if err != nil {
		return err
	}
	if len(plan.ToUpdate) == 0 {
		fmt.Fprintf(errOut, "Every vault of %s already holds this change.\n", dir.Name)
		return nil
	}
	if precheck != nil {
		if err := precheck(plan.Current); err != nil {
			return err
		}
	}
	if len(plan.Done) > 0 {
		fmt.Fprintf(errOut, "Finishing an earlier change: %s already hold it, %s do not.\n",
			strings.Join(plan.Done, ", "), strings.Join(plan.ToUpdate, ", "))
	}
	if !yes {
		ok, cErr := confirm(cmd, env, fmt.Sprintf("%s (%s, on %s)?", summary, handle, dir.Name))
		if cErr != nil {
			return cErr
		}
		if !ok {
			return fmt.Errorf("aborted")
		}
	}
	var enrolments []vault.Enrolment
	for _, o := range opts {
		if o.enrol == nil {
			continue
		}
		e, err := o.enrol(plan.Target)
		if err != nil {
			return err
		}
		enrolments = append(enrolments, e...)
	}
	appr, err := directApproval(cmd, env, dir, handle, audience, vaultTok, attTok, plan, summary)
	if err != nil {
		return err
	}
	appr.Enrolments = enrolments
	results := secrets.ApplyDirect(ctx, dir, attTok, handle, plan, appr)

	// Every vault is read back: what each holds now is the result.
	fresh, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
	if err != nil {
		return fmt.Errorf("changed, but the vaults could not be read back: %w", err)
	}
	after, rerr := secrets.ReadMemberPolicies(ctx, dir, fresh, attTok, handle)
	rows := [][]string{}
	out := []map[string]any{}
	allDone := rerr == nil
	for _, m := range after {
		state := "holds the change"
		if m.PD != plan.TargetPD {
			state = "does NOT hold the change"
			if e := results[m.Endpoint]; e != nil {
				state += ": " + e.Error()
			}
			allDone = false
		}
		rows = append(rows, []string{m.Endpoint, fmt.Sprintf("v%d", m.Version), shortPD(m.PD), state})
		out = append(out, map[string]any{"vault": m.Endpoint, "version": m.Version, "pd": m.PD, "holds_change": m.PD == plan.TargetPD})
	}
	if err := output.Emit(env.Format, map[string]any{"handle": handle, "constellation": dir.Name, "target_pd": plan.TargetPD, "vaults": out, "complete": allDone},
		func() output.Table {
			return output.Table{Headers: []string{"VAULT", "VERSION", "PD (sent " + shortPD(plan.TargetPD) + ")", "RESULT"}, Rows: rows}
		}); err != nil {
		return err
	}
	if rerr != nil {
		return fmt.Errorf("the vaults could not all be read back: %w", rerr)
	}
	if !allDone {
		if samePDs(after) {
			// Every vault agrees on one policy, not the one sent: either a
			// vault build that writes the same policy differently, or a
			// different policy. Running the command again tells them apart:
			// it plans from what the vaults now hold, and finds nothing to do
			// when they already hold the change.
			return fmt.Errorf("every vault now holds the same policy (pd %s), which is not the policy sent (pd %s) as written; "+
				"run the same command again: it reports \"already holds this change\" if the vaults only wrote it differently, "+
				"and plans the change again otherwise", shortPD(after[0].PD), shortPD(plan.TargetPD))
		}
		return fmt.Errorf("the change is not on every vault; run the same command again to finish it")
	}
	return nil
}

// shortPD is a policy digest cut to tell digests apart in a table.
func shortPD(pd string) string {
	if len(pd) > 16 {
		return pd[:16]
	}
	return pd
}

// samePDs reports whether every member read back holds the same policy.
func samePDs(ms []secrets.MemberPolicy) bool {
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms[1:] {
		if m.PD != ms[0].PD {
			return false
		}
	}
	return true
}

// keyHome is the constellation a key was read from.
type keyHome struct {
	dir      *api.VaultDirectory
	audience string
	vaultTok string
	members  []secrets.MemberPolicy
	// active is whether it is the active constellation: after a vault roll an
	// older one keeps the key's old copy.
	active bool
	// skipped says why an earlier constellation could not be read. The key may
	// be there too.
	skipped []string
}

// mayChange refuses a change when an earlier constellation could not be read:
// the key in use may be there, and only its old copy would change.
func (h *keyHome) mayChange() error {
	if len(h.skipped) == 0 {
		return nil
	}
	return fmt.Errorf("nothing was changed: the key was found on %s, but it may also be on a constellation that could not be read (%s); try again when it answers",
		h.dir.Name, strings.Join(h.skipped, "; "))
}

// findKeyVaults finds the live constellation holding handle, where every
// member answers with its policy.
func findKeyVaults(ctx context.Context, env *Env, client *api.Client, handle, attTok string) (*keyHome, error) {
	cons, err := client.LiveVaultConstellations(ctx)
	if err != nil {
		return nil, err
	}
	return readKeyHome(ctx, env, client, handle, attTok, cons)
}

// readKeyHome is findKeyVaults over the constellations given.
func readKeyHome(ctx context.Context, env *Env, client *api.Client, handle, attTok string, cons []api.LiveConstellation) (*keyHome, error) {
	return pickKeyHome(handle, cons, func(c api.LiveConstellation) (*keyHome, error) {
		d, err := client.VaultDirectoryAt(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		audience, err := vaultApprovalAudience(d.OIDCAudience)
		if err != nil {
			return nil, err
		}
		tok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
		if err != nil {
			return nil, err
		}
		members, err := secrets.ReadMemberPolicies(ctx, d, tok, attTok, handle)
		if err != nil {
			return nil, err
		}
		return &keyHome{dir: d, audience: audience, vaultTok: tok, members: members}, nil
	})
}

// pickKeyHome returns the first constellation that read answers for. Only
// "every vault says the key is not here" passes over one in silence.
func pickKeyHome(handle string, cons []api.LiveConstellation, read func(api.LiveConstellation) (*keyHome, error)) (*keyHome, error) {
	var skipped []string
	for _, c := range cons {
		h, err := read(c)
		if err == nil {
			h.active, h.skipped = c.Active, skipped
			return h, nil
		}
		if !errors.Is(err, secrets.ErrKeyNotFound) {
			skipped = append(skipped, fmt.Sprintf("%s: %v", c.Name, err))
		}
	}
	if len(skipped) == 0 {
		return nil, fmt.Errorf("no live constellation holds %s", handle)
	}
	return nil, fmt.Errorf("%s was not found, and some constellations could not be read: %s", handle, strings.Join(skipped, "; "))
}

// directApproval is the approval the key's own UpdatePolicy rule asks for,
// given to the vaults directly: none, or binding v2. Either way the update is
// an update_policy_from naming the members and the policy it replaces: the
// vaults take no other.
func directApproval(cmd *cobra.Command, env *Env, dir *api.VaultDirectory, handle, audience, vaultTok, attTok string,
	plan secrets.DirectPlan, summary string) (secrets.DirectApproval, error) {
	ctx := cmd.Context()
	var kp vault.KeyPolicy
	if err := json.Unmarshal(plan.Current, &kp); err != nil {
		return secrets.DirectApproval{}, fmt.Errorf("the key's policy: %w", err)
	}
	binding, err := secrets.BindingVersion(kp, vault.OpUpdatePolicy)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	replacedPD, err := vault.PolicyDigestJSON(plan.Current)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	ids, err := secrets.ConstellationIdentities(ctx, dir.Endpoints, dir.MRENCLAVE, dir.AttestationServer, attTok)
	if err != nil {
		return secrets.DirectApproval{}, fmt.Errorf("read the vaults' identities: %w", err)
	}
	if binding == 0 {
		return secrets.DirectApproval{Bearer: vaultTok, BindingMembers: secrets.MemberIDs(ids), ReplacedPD: replacedPD}, nil
	}
	actx := map[string]string{"summary": summary, "change": summary}
	switch {
	case strings.Contains(handle, "/manager/data/"):
		actx["key_type"] = "machine data"
	case strings.Contains(handle, "/registry-cred/"):
		actx["key_type"] = "registry credential"
	}
	// The card's heading names the key itself, not the wallet's fallback.
	cardName := "key " + handle
	if kt := actx["key_type"]; kt != "" {
		cardName = kt + " key " + handle
	}
	actx = withCardName(actx, cardName)
	bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	a, err := secrets.UpdatePolicyApproval(handle, uint64(plan.Version), ids, plan.Target, plan.Current, audience, actx)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	target := secrets.KeyTarget{Handle: handle, Endpoints: dir.Endpoints, MRENCLAVE: dir.MRENCLAVE,
		AttServer: dir.AttestationServer, AttToken: attTok, Bearer: vaultTok}
	// A rule that also requires a pinned security key: its proof must be in
	// hand before the owner is asked anything (wire formats §15.13).
	keyApprovals, err := secrets.CredentialApprovals(ctx, target, vault.OpUpdatePolicy, a, cmd.ErrOrStderr())
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	// The owner's approval: the bearer of a step-up rule, or a Relayed proof
	// for an Approvals rule naming the owner (a key owned at a provider, wire
	// formats §15.12); a rule naming neither takes the owner's plain bearer.
	consent, err := secrets.PlanConsent(plan.Current, vault.OpUpdatePolicy)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	tok := vaultTok
	if consent.StepUp || consent.OwnerRelayed {
		oa := a
		if !consent.StepUp {
			oa.IssuerIndex = consent.OwnerIndex
		}
		owner, err := secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, oa, secrets.OpenBrowser, cmd.ErrOrStderr())
		if errors.Is(err, secrets.ErrDeclined) {
			return secrets.DirectApproval{}, fmt.Errorf("%w: the policy was not changed", err)
		}
		if err != nil {
			return secrets.DirectApproval{}, err
		}
		if consent.StepUp {
			tok = owner
		} else {
			keyApprovals = append(keyApprovals, secrets.OwnerRelayedEntry(owner))
		}
	}
	// A rule that also requires a pinned wallet holder: its phone's proof
	// goes with the change (wire formats §13.3).
	approve, fetch := holderApprovers(cmd, env)
	approvals, err := secrets.HolderApprovals(ctx, target, vault.OpUpdatePolicy, a, approve, fetch, cmd.ErrOrStderr())
	if errors.Is(err, secrets.ErrDeclined) {
		return secrets.DirectApproval{}, fmt.Errorf("%w: the policy was not changed", err)
	}
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	approvals = append(approvals, keyApprovals...)
	return secrets.DirectApproval{Bearer: tok, BindingMembers: secrets.MemberIDs(ids), ReplacedPD: replacedPD, Approvals: approvals}, nil
}

// holderApprovers asks a pinned wallet holder for an approval through
// privasys.id, and reads the holder's record from there to bring the vaults
// up to date first (wire formats §13.3, §13.5).
func holderApprovers(cmd *cobra.Command, env *Env) (
	func(context.Context, secrets.ApprovalV2) (string, error),
	func(context.Context, string) ([]vault.SignedStatement, error),
) {
	approve := func(ctx context.Context, h secrets.ApprovalV2) (string, error) {
		b, err := auth.AccessToken(ctx, env.Cfg.Issuer)
		if err != nil {
			return "", err
		}
		return secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, b, h, secrets.OpenBrowser, cmd.ErrOrStderr())
	}
	fetch := func(ctx context.Context, holderID string) ([]vault.SignedStatement, error) {
		b, err := auth.AccessToken(ctx, env.Cfg.Issuer)
		if err != nil {
			return nil, err
		}
		return secrets.FetchHolderRecord(ctx, env.Cfg.Issuer, b, holderID)
	}
	return approve, fetch
}

func newKeyPolicyAddHolderCmd() *cobra.Command {
	var holder string
	var ops []string
	var yes bool
	cmd := &cobra.Command{
		Use:   "add-holder <key-handle> --holder <holder-id> [--op DeleteKey ...]",
		Short: "Require a pinned wallet holder's phone approval for some operations",
		Long: `Adds a pinned wallet holder to the key's policy, in a manager slot, and
makes every rule that lets a person perform one of the named operations also
require that holder's phone approval, which the vaults verify themselves.
The key's existing conditions stay. The holder always approves rule changes
too, so a sign-in alone can never remove it.

Vaults that predate holders refuse the new policy, and nothing changes.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, client, err := keyPolicyEnv(cmd)
			if err != nil {
				return err
			}
			summary := fmt.Sprintf("Require wallet holder %s… to approve %s and rule changes", holder[:min(12, len(holder))], strings.Join(ops, ", "))
			return directKeyPolicyChange(cmd, env, client, args[0], summary, yes,
				func(cur json.RawMessage) (json.RawMessage, error) {
					return secrets.ExpectHolderApprovals(cur, holder, ops)
				}, nil)
		},
	}
	cmd.Flags().StringVar(&holder, "holder", "", "the holder id (64 hex digits)")
	cmd.Flags().StringArrayVar(&ops, "op", []string{"DeleteKey"}, "an operation the holder must approve (repeatable; UpdatePolicy is always added)")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	_ = cmd.MarkFlagRequired("holder")
	return cmd
}

func newKeyPolicyRemoveHolderCmd() *cobra.Command {
	var holder string
	var yes bool
	cmd := &cobra.Command{
		Use:   "remove-holder <key-handle> --holder <holder-id>",
		Short: "Stop requiring a pinned wallet holder's approval",
		Long: `Removes a pinned wallet holder from the key's policy: the rules no longer
require its phone approval. The vaults accept this only with your approval
AND the holder's own phone approval, since the key's rule changes require it.

In development: only vaults from the release after vault-v0.48.0 remove
holders.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, client, err := keyPolicyEnv(cmd)
			if err != nil {
				return err
			}
			summary := fmt.Sprintf("Stop requiring wallet holder %s…", holder[:min(12, len(holder))])
			return directKeyPolicyChange(cmd, env, client, args[0], summary, yes,
				func(cur json.RawMessage) (json.RawMessage, error) {
					return secrets.ExpectHolderRemoval(cur, holder)
				}, nil)
		},
	}
	cmd.Flags().StringVar(&holder, "holder", "", "the holder id (64 hex digits)")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	_ = cmd.MarkFlagRequired("holder")
	return cmd
}
