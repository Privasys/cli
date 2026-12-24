package cmd

// Owner-approved app policy.
//
// Who owns an app, which peers it may call and who may call it are the owner's
// statements, not the platform's. This command builds the document, asks the
// owner to approve it on their device, and uploads it with that approval. The
// platform stores and delivers it; the enclave checks that the approval binds
// this exact document and that it came from the subject the app pinned, so
// nothing between here and the enclave can change what the app enforces.
//
// It is the same ceremony as a promote: the identity provider fixes the
// binding, the wallet shows what is being approved, and the token that comes
// back authorises that one operation.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

func newAppsPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Approve the app's own policy: owners, dependencies, allowed callers and domains",
		Long: `An app's policy says who owns it, which peers it may call and who may call
it. You approve it on your device, the platform carries it, and the enclave
verifies the approval, so the platform distributes the policy without being
able to write it.

The first document an app accepts pins the subject who approved it. After that
only that subject's approvals are accepted, and only with a higher sequence
number, so an older document cannot be replayed. Hand the app to someone else
with --approver, in a document you approve.

Entries may name a peer by app id, which survives that peer's releases. Pin a
peer's measurements only when you want a specific build, and expect to approve
again when it moves.`,
	}
	cmd.AddCommand(newAppsPolicyShowCmd(), newAppsPolicySignCmd())
	return cmd
}

func newAppsPolicyShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <app>",
		Short: "Show the approved policy the platform holds for this app",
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
			out, err := client.GetAppPolicy(cmd.Context(), appID)
			if err != nil {
				return err
			}
			return output.Emit(env.Format, out, func() output.Table { return policyTable(out) })
		},
	}
}

func newAppsPolicySignCmd() *cobra.Command {
	var (
		seq        uint64
		deps       string
		callers    string
		owners     []string
		approver   string
		domains    []string
		clearDoms  bool
		fresh      bool
		readers    []string
		clearRdrs  bool
		keepCons   bool
		narrowCons bool
		allowBlds  []string
		printOnly  bool
		fromFile   string
		label      string
		dryRun     bool
		oneByOne   bool
	)
	cmd := &cobra.Command{
		Use:     "approve <app> [<app>...]",
		Aliases: []string{"sign"},
		Short:   "Approve this app's policy and upload it",
		Long: `Builds the policy document, asks you to approve it on your device, and uploads
it with that approval. The platform delivers it to the running app, which
checks that the approval binds this exact document.

  --seq              the document's sequence number; must be higher than the
                     last one the app accepted (default: the stored one plus 1)
  --dependencies     dependency set JSON, or @file: {"entries":[...]}
  --allowed-callers  allowed-caller JSON, or @file:
                     {"entries":[...],"platforms":[...]}
  --owner            a platform subject that owns this app (repeatable)
  --approver         hand the app's policy to this subject; you approve the
                     handover, they approve everything after it
  --domains          your own hostnames the enclave may obtain a certificate
                     for and serve directly (comma-separated); see
                     privasys apps domains
  --clear-domains    stop serving any hostname directly
  --fresh            start from an empty document instead of the stored one
  --keep-constellation
                     keep the stored constellation instead of pinning the
                     vault build the app's data key is on
  --allow-build      a published vault release the key may also be loaded
                     from, approved ahead of a vault roll (repeatable)
  --narrow-constellation
                     let the pin drop vault builds the stored policy lists
  --print            print the document and its digest without approving

The document starts from the one the platform holds for the app, so approving
one change keeps the rest: the flags you pass replace their own field only.

For an app with a data key on vaults, the document also pins the vault build
the key is on (its "constellation"): the app then loads its key from vaults of
no other build, and backs up and restores only with one pinned. The CLI pins
the build of the vault group the platform addresses the key on, only after
reading the key there itself, over attested connections, and checking that
the build is a published vault release. A move between groups of that build
needs no new approval. Before a vault roll to a new build, approve it ahead
with --allow-build <its release, vault-vX.Y.Z>; once the key has moved,
approve with --narrow-constellation to narrow the pin back to the one build it
is on. Approve refuses, before asking anything, a pin that would drop a build
the stored policy lists without one of --narrow-constellation, --allow-build
for that build, or --keep-constellation. The terminal states each document's
final constellation.

Several apps take one approval. Name them to apply the same flags to each, or
give each app its own changes with --from-file:

  {"apps":[{"app":"drive","allowed_callers":{"entries":[...]}},
           {"app":"mail-connector","dependencies":{"entries":[...]},"seq":12}]}

An entry takes app, seq, dependencies, allowed_callers, owners, approver,
domains, clear_domains, metrics_readers, clear_metrics_readers, fresh,
keep_constellation, narrow_constellation and allow_builds.

  --from-file        the apps to approve and each one's changes
  --label            the description on the approval card
  --dry-run          print the exact operations without asking for an approval
  --one-by-one       one approval per app`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			change := policyChange{
				Seq: seq, Dependencies: deps, AllowedCallers: callers, Owners: owners, Approver: approver,
				Domains: domains, ClearDomains: clearDoms, Fresh: fresh, KeepConstellation: keepCons, NarrowConstellation: narrowCons, AllowBuilds: allowBlds,
				MetricsReaders: readers, ClearMetricsReaders: clearRdrs,
			}
			if err := change.check(); err != nil {
				return err
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if err := change.checkPin(env.Cfg.Endpoint); err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			if fromFile != "" || len(args) > 1 || dryRun || oneByOne {
				if printOnly {
					return fmt.Errorf("--print shows one app's document; use --dry-run for several")
				}
				changes, err := policyChanges(args, fromFile, change, cmd.Flags().Changed("seq"))
				if err != nil {
					return err
				}
				return runPolicyApprovals(cmd, env, client, changes, label, dryRun, oneByOne)
			}
			if len(args) != 1 {
				return fmt.Errorf("name an app, or give --from-file")
			}
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			policy, err := buildPolicy(ctx, client, appID, change, approvePinner(env, client))
			if err != nil {
				return err
			}
			docBytes, digest := policy.bytes, policy.digest
			fmt.Fprintln(cmd.ErrOrStderr(), "Constellation: "+policy.constellationNote())
			if printOnly {
				fmt.Fprintln(cmd.OutOrStdout(), string(docBytes))
				fmt.Fprintln(cmd.ErrOrStderr(), "digest: "+digest)
				return nil
			}

			bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			actx := policy.approvalContext(ctx, client, args[0])
			// The app's enclave checks the approval: it is issued for the
			// audience of the app's platform, on the approval text with no
			// vaults (wire formats §16), with the document as signed.
			token, err := secrets.RequestAppPolicyApproval(ctx, env.Cfg.Issuer, bearer, secrets.AppPolicyApproval{
				// The app id as the document and the runtime write it: no dashes.
				AppID: strings.ReplaceAll(policy.appID, "-", ""), Document: policy.bytes, Seq: policy.seq,
				Audience: auth.CurrentPlatformAudience(), Context: actx,
			}, secrets.OpenBrowser, cmd.ErrOrStderr())
			if err != nil {
				return fmt.Errorf("approval: %w", err)
			}

			out, err := policy.upload(ctx, client, token)
			if err != nil {
				return err
			}
			result := map[string]interface{}{"status": "approved", "id": appID, "seq": policy.seq, "digest": digest}
			note := ""
			if delivered, ok := out["delivered"].(bool); ok {
				result["delivered"] = delivered
				if !delivered {
					note = "; not delivered to a running app yet, it applies on the next deploy"
				}
			}
			if msg, ok := out["delivery_error"].(string); ok && msg != "" {
				result["delivery_error"] = msg
				fmt.Fprintln(cmd.ErrOrStderr(), "delivery failed: "+output.Cell(msg))
			}
			return emitDone(cmd, env, result, "Policy approved and uploaded (seq %d)%s", policy.seq, note)
		},
	}
	cmd.Flags().Uint64Var(&seq, "seq", 0, "sequence number (default: stored + 1)")
	cmd.Flags().StringVar(&deps, "dependencies", "", "dependency set JSON or @file")
	cmd.Flags().StringVar(&callers, "allowed-callers", "", "allowed-caller JSON or @file")
	cmd.Flags().StringArrayVar(&owners, "owner", nil, "platform subject that owns this app (repeatable)")
	cmd.Flags().StringVar(&approver, "approver", "", "hand the app's policy to this subject")
	cmd.Flags().StringSliceVar(&domains, "domains", nil, "hostnames the enclave may certify and serve directly (comma-separated)")
	cmd.Flags().BoolVar(&clearDoms, "clear-domains", false, "stop serving any hostname directly")
	cmd.Flags().BoolVar(&fresh, "fresh", false, "start from an empty document instead of the stored one")
	cmd.Flags().StringArrayVar(&readers, "metrics-reader", nil, "platform subject who may read the app's usage dashboard (repeatable)")
	cmd.Flags().BoolVar(&clearRdrs, "clear-metrics-readers", false, "let no one read the app's usage dashboard")
	if !metricsReadersLive {
		_ = cmd.Flags().MarkHidden("metrics-reader")
		_ = cmd.Flags().MarkHidden("clear-metrics-readers")
	}
	cmd.Flags().BoolVar(&keepCons, "keep-constellation", false, "keep the stored constellation instead of pinning the build the app's data key is on")
	cmd.Flags().StringArrayVar(&allowBlds, "allow-build", nil, "a published vault release (vault-vX.Y.Z) the app's data key may also be loaded from, ahead of a vault roll (repeatable)")
	cmd.Flags().BoolVar(&narrowCons, "narrow-constellation", false, "let the pin drop vault builds the stored policy lists")
	if !constellationBuildsLiveProduction {
		_ = cmd.Flags().MarkHidden("narrow-constellation")
		_ = cmd.Flags().MarkHidden("keep-constellation")
		_ = cmd.Flags().MarkHidden("allow-build")
	}
	cmd.Flags().BoolVar(&printOnly, "print", false, "print the document and its digest without approving")
	cmd.Flags().StringVar(&fromFile, "from-file", "", "JSON file naming the apps to approve and each one's changes")
	cmd.Flags().StringVar(&label, "label", "", "the description on the approval card, for several apps")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the exact operations without asking for an approval")
	cmd.Flags().BoolVar(&oneByOne, "one-by-one", false, "one approval per app")
	return cmd
}

// policyChange is what an approval changes in one app's policy document.
type policyChange struct {
	App            string          `json:"app"`
	Seq            uint64          `json:"seq"`
	Dependencies   string          `json:"-"`
	AllowedCallers string          `json:"-"`
	RawDeps        json.RawMessage `json:"dependencies"`
	RawCallers     json.RawMessage `json:"allowed_callers"`
	Owners         []string        `json:"owners"`
	Approver       string          `json:"approver"`
	Domains        []string        `json:"domains"`
	ClearDomains   bool            `json:"clear_domains"`
	Fresh          bool            `json:"fresh"`
	// MetricsReaders replaces who may read the app's usage dashboard;
	// ClearMetricsReaders lets no one.
	MetricsReaders      []string `json:"metrics_readers"`
	ClearMetricsReaders bool     `json:"clear_metrics_readers"`
	// KeepConstellation carries the stored constellation instead of pinning
	// the one the app's data key is on.
	KeepConstellation bool `json:"keep_constellation"`
	// NarrowConstellation lets the pin drop builds the stored document
	// lists; without it such a pin is refused.
	NarrowConstellation bool `json:"narrow_constellation"`
	// AllowBuilds names published vault releases approved besides the
	// build the key is on now, ahead of a vault roll.
	AllowBuilds []string `json:"allow_builds"`
}

func (c policyChange) check() error {
	if c.ClearDomains && len(c.Domains) > 0 {
		return fmt.Errorf("--domains and --clear-domains cannot be used together")
	}
	if c.ClearMetricsReaders && len(c.MetricsReaders) > 0 {
		return fmt.Errorf("--metrics-reader and --clear-metrics-readers cannot be used together")
	}
	if (c.ClearMetricsReaders || len(c.MetricsReaders) > 0) && !metricsReadersLive {
		return errMetricsReadersNotLive
	}
	if len(c.AllowBuilds) > 0 && c.KeepConstellation {
		return fmt.Errorf("--allow-build and --keep-constellation cannot be used together")
	}
	if c.NarrowConstellation && c.KeepConstellation {
		return fmt.Errorf("--narrow-constellation and --keep-constellation cannot be used together")
	}
	return nil
}

// checkPin refuses the flags that shape the constellation on a platform
// whose runtimes do not read the builds-only form yet. --narrow-constellation
// is not one: it only lets a document drop builds, and --fresh may need it on
// any platform.
func (c policyChange) checkPin(endpoint string) error {
	if (len(c.AllowBuilds) > 0 || c.KeepConstellation) && !constellationBuildsLiveOn(endpoint) {
		return errConstellationNotLive
	}
	return nil
}

// policyChanges lists the apps to approve: each from --from-file with its own
// changes, or each named app with the same flags.
func policyChanges(args []string, fromFile string, flags policyChange, seqSet bool) ([]policyChange, error) {
	if fromFile == "" {
		if len(args) == 0 {
			return nil, fmt.Errorf("name the apps, or give --from-file")
		}
		if seqSet && len(args) > 1 {
			return nil, fmt.Errorf("--seq applies to one app; give each its own in --from-file")
		}
		out := make([]policyChange, len(args))
		for i, app := range args {
			out[i] = flags
			out[i].App = app
		}
		return out, nil
	}
	if len(args) > 0 {
		return nil, fmt.Errorf("--from-file names the apps; give no app on the command line")
	}
	raw, err := os.ReadFile(fromFile)
	if err != nil {
		return nil, err
	}
	var plan struct {
		Apps []policyChange `json:"apps"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&plan); err != nil {
		return nil, fmt.Errorf("%s: %w", fromFile, err)
	}
	if len(plan.Apps) == 0 {
		return nil, fmt.Errorf("%s names no apps", fromFile)
	}
	for i := range plan.Apps {
		c := &plan.Apps[i]
		if c.App == "" {
			return nil, fmt.Errorf("%s: entry %d names no app", fromFile, i)
		}
		if err := c.check(); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", fromFile, c.App, err)
		}
		c.Dependencies, c.AllowedCallers = string(c.RawDeps), string(c.RawCallers)
	}
	return plan.Apps, nil
}

// builtPolicy is a policy document ready for approval.
type builtPolicy struct {
	appID  string
	seq    uint64
	doc    map[string]any
	bytes  []byte
	digest string
	// pin is the constellation this document pins afresh, nil when it carries
	// the stored one or has none.
	pin *constellationPin
	// current is the document in force, compact JSON, for the wallet to show
	// the change; "" when there is none or it is too large.
	current string
	// dropped is the builds of the stored constellation the pin leaves out,
	// with --narrow-constellation.
	dropped []string
}

// buildPolicy starts from the document the platform holds, so approving one
// change keeps the rest.
// pin, when given, pins the constellation the app's data key is on, unless the
// change keeps the stored one.
func buildPolicy(ctx context.Context, client *api.Client, appID string, c policyChange, pin constellationPinner) (*builtPolicy, error) {
	cur, _ := client.GetAppPolicy(ctx, appID)
	seq := c.Seq
	if seq == 0 {
		seq = 1
		if cur != nil {
			if stored, ok := cur["seq"].(float64); ok {
				seq = uint64(stored) + 1
			}
		}
	}
	doc := map[string]any{}
	// The stored constellation, even with --fresh: a pin may not drop its
	// builds unasked.
	var storedBuilds []string
	if cur != nil {
		stored := mergeStoredPolicy(cur["document"])
		storedBuilds = constellationBuilds(stored["constellation"])
		if !c.Fresh {
			doc = stored
		}
	}
	doc["v"] = 1
	doc["app_id"] = strings.ReplaceAll(appID, "-", "")
	doc["seq"] = seq
	if c.Approver != "" {
		doc["approver"] = c.Approver
	}
	if len(c.Owners) > 0 {
		doc["owners"] = c.Owners
	}
	if c.Dependencies != "" {
		raw, err := parseJSONDataArg(c.Dependencies)
		if err != nil {
			return nil, fmt.Errorf("--dependencies: %w", err)
		}
		doc["dependencies"] = json.RawMessage(raw)
	}
	if c.AllowedCallers != "" {
		raw, err := parseJSONDataArg(c.AllowedCallers)
		if err != nil {
			return nil, fmt.Errorf("--allowed-callers: %w", err)
		}
		doc["allowed_callers"] = json.RawMessage(raw)
	}
	if len(c.Domains) > 0 {
		names, err := normalisePolicyDomains(c.Domains)
		if err != nil {
			return nil, fmt.Errorf("--domains: %w", err)
		}
		doc["domains"] = names
	}
	if c.ClearDomains {
		doc["domains"] = []string{}
	}
	if len(c.MetricsReaders) > 0 {
		subs, err := normaliseMetricsReaders(c.MetricsReaders)
		if err != nil {
			return nil, fmt.Errorf("--metrics-reader: %w", err)
		}
		doc["metrics_readers"] = subs
	}
	if c.ClearMetricsReaders {
		doc["metrics_readers"] = []string{}
	}
	var pinned *constellationPin
	if pin != nil && !c.KeepConstellation {
		p, err := pin(ctx, appID, c.AllowBuilds)
		if err != nil {
			return nil, fmt.Errorf("the constellation to pin: %w", err)
		}
		if p != nil {
			raw, err := json.Marshal(p.doc())
			if err != nil {
				return nil, err
			}
			doc["constellation"] = json.RawMessage(raw)
			pinned = p
		}
	}
	// Whatever built it (a pin, or --fresh with nothing to pin), the final
	// document may not drop a build the stored one lists unasked.
	dropped := droppedBuilds(storedBuilds, constellationBuilds(doc["constellation"]))
	if len(dropped) > 0 && !c.NarrowConstellation {
		return nil, errDropsBuilds(dropped)
	}
	// Compact bytes: the approval binds their digest, and anything that
	// re-encoded the JSON on the way would break it.
	docBytes, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(docBytes)
	return &builtPolicy{appID: appID, seq: seq, doc: doc, bytes: docBytes, digest: hex.EncodeToString(sum[:]), pin: pinned, dropped: dropped,
		current: currentDocument(cur)}, nil
}

// handle is what the approval binds. The namespace is disjoint from vault key
// handles, so a policy approval can never stand for a vault operation.
func (p *builtPolicy) handle() string {
	return "app:" + strings.ToLower(strings.ReplaceAll(p.appID, "-", "")) + ":policy"
}

// approvalContext is what the wallet shows the approver: the app's friendly
// name, not the id or whatever was typed. Display only, outside the binding.
func (p *builtPolicy) approvalContext(ctx context.Context, client *api.Client, typed string) map[string]string {
	name := appFriendlyName(ctx, client, p.appID)
	if name == "" {
		name = typed
	}
	summary := policySummaryNamed(p.doc, func(id string) string { return appFriendlyName(ctx, client, id) })
	if line := constellationLine(p.doc, p.pin); line != "" {
		if len(p.dropped) > 0 {
			line += "; no longer from build " + shortBuilds(p.dropped)
		}
		summary += "\n" + line
	}
	out := map[string]string{
		"app_name": name,
		"version":  fmt.Sprintf("policy seq %d", p.seq),
		"key_type": "app policy",
		"app_id":   p.appID,
		// What the document does, in words, next to the digest it binds,
		// with the apps it lists named as the control plane names them.
		"summary": summary,
	}
	if p.current != "" {
		out[secrets.ContextCurrentDocument] = p.current
	}
	return out
}

// currentDocument is the stored policy document as compact JSON text, for
// the wallet to compare the new one with: "" when there is none, or when it
// is over secrets.MaxCurrentDocumentBytes.
func currentDocument(stored map[string]interface{}) string {
	doc, ok := stored["document"].(map[string]interface{})
	if !ok || len(doc) == 0 {
		return ""
	}
	b, err := json.Marshal(doc)
	if err != nil || len(b) > secrets.MaxCurrentDocumentBytes {
		return ""
	}
	return string(b)
}

// upload hands the platform the document with its approval.
func (p *builtPolicy) upload(ctx context.Context, client *api.Client, token string) (map[string]interface{}, error) {
	envelope, err := json.Marshal(map[string]any{
		"document":       json.RawMessage(p.bytes),
		"approval_token": token,
	})
	if err != nil {
		return nil, err
	}
	return client.SetAppPolicy(ctx, p.appID, envelope)
}

// runPolicyApprovals approves several apps' policies under one approval.
func runPolicyApprovals(cmd *cobra.Command, env *Env, client *api.Client, changes []policyChange, label string, dryRun, oneByOne bool) error {
	ctx := cmd.Context()
	pin := approvePinner(env, client)
	targets := make([]approvalTarget, 0, len(changes))
	seen := map[string]bool{}
	for _, change := range changes {
		change := change
		appID, err := resolveAppID(ctx, client, change.App)
		if err != nil {
			return err
		}
		if seen[appID] {
			return fmt.Errorf("%s is named twice", change.App)
		}
		if err := change.checkPin(env.Cfg.Endpoint); err != nil {
			return fmt.Errorf("%s: %w", change.App, err)
		}
		seen[appID] = true
		targets = append(targets, approvalTarget{Name: change.App, Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			return preparePolicy(ctx, client, appID, change, pin)
		}})
	}
	if label == "" {
		label = fmt.Sprintf("Policies of %d apps", len(targets))
		if len(targets) == 1 {
			label = "Policy of " + changes[0].App
		}
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Platform: %s\n", env.Cfg.Endpoint)
	run := &approvalRun{
		Label: label, Issuer: env.Cfg.Issuer, Targets: targets, Parallel: 4, DryRun: dryRun, OneByOne: oneByOne,
		Bearer: func(ctx context.Context) (string, error) { return auth.AccessToken(ctx, env.Cfg.Issuer) },
		Refresh: func(ctx context.Context) error {
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err == nil {
				client.Token = tok
			}
			return err
		},
		Ask:  func(prompt string) (bool, error) { return confirm(cmd, env, prompt) },
		Open: secrets.OpenBrowser,
		Out:  cmd.ErrOrStderr(),
	}
	if err := run.Run(ctx); err != nil {
		return err
	}
	names := make([]string, 0, len(changes))
	for _, c := range changes {
		names = append(names, c.App)
	}
	status, done := "approved", "Approved"
	if dryRun {
		status, done = "dry_run", "Dry run, nothing was approved"
	}
	return emitDone(cmd, env, map[string]interface{}{"status": status, "apps": names}, "%s: %s", done, strings.Join(names, ", "))
}

// policyTable is the policy the platform holds, for a person. The document
// itself is in --format json.
func policyTable(p map[string]interface{}) output.Table {
	doc, _ := p["document"].(map[string]interface{})
	entries := func(k string) string {
		m, _ := doc[k].(map[string]interface{})
		list, _ := m["entries"].([]interface{})
		if m == nil {
			return "not in the policy"
		}
		return fmt.Sprint(len(list))
	}
	words := func(k string) string {
		list, _ := doc[k].([]interface{})
		out := make([]string, 0, len(list))
		for _, v := range list {
			out = append(out, fmt.Sprint(v))
		}
		if len(out) == 0 {
			return "not in the policy"
		}
		return strings.Join(out, ", ")
	}
	rows := [][]string{
		{"app", output.Str(p, "app")},
		{"seq", output.Str(p, "seq")},
		{"updated", output.When(output.Str(p, "updated_at"))},
		{"owners", words("owners")},
		{"dependencies", entries("dependencies")},
		{"allowed callers", entries("allowed_callers")},
		{"domains", words("domains")},
	}
	// It says only whether the platform could hand the policy to the enclave
	// last time, not which policy the enclave enforces: that is apps attest.
	if d := output.Str(p, "last_delivery"); d != "" {
		rows = append(rows, []string{"last delivery", d})
	}
	if since := output.Str(p, "delivery_failed_since"); since != "" {
		rows = append(rows, []string{"delivery failing since", output.When(since)}, []string{"delivery error", strings.TrimSpace(output.Str(p, "delivery_error"))})
	}
	return output.Table{Headers: []string{"FIELD", "VALUE"}, Rows: rows}
}

func preparePolicy(ctx context.Context, client *api.Client, appID string, change policyChange, pin constellationPinner) ([]*approvalOp, error) {
	policy, err := buildPolicy(ctx, client, appID, change, pin)
	if err != nil {
		return nil, err
	}
	display := policy.approvalContext(ctx, client, change.App)
	audience := auth.CurrentPlatformAudience()
	return []*approvalOp{{
		BatchEntry: secrets.BatchEntry{
			Operation: "app_policy", Handle: policy.handle(), MeasurementDigest: policy.digest,
			PolicyVersion: policy.seq, Context: display,
		},
		// The app's enclave checks the approval: its platform's audience, on
		// the approval text with no vaults and the document as signed (wire
		// formats §16).
		Audience: audience,
		App: &secrets.AppPolicyApproval{
			AppID: strings.ReplaceAll(policy.appID, "-", ""), Document: policy.bytes, Seq: policy.seq,
			Audience: audience, Context: display,
		},
		Name:  display["app_name"],
		Kind:  "app policy",
		Notes: []string{"constellation: " + policy.constellationNote()},
		Apply: func(ctx context.Context, token string) (string, error) {
			out, err := policy.upload(ctx, client, token)
			if err != nil {
				return "", err
			}
			if msg := output.Str(out, "delivery_error"); msg != "" {
				return "", fmt.Errorf("uploaded, but delivery failed: %s", msg)
			}
			if delivered, ok := out["delivered"].(bool); ok && !delivered {
				return fmt.Sprintf("seq %d, applies on the next deploy", policy.seq), nil
			}
			return fmt.Sprintf("seq %d", policy.seq), nil
		},
	}}, nil
}

// mergeStoredPolicy returns the fields of the stored document that carry
// over to the next one: owners, dependencies, allowed callers, constellation,
// domains and metrics readers. Not the approver: a document without one keeps the current
// approver, so repeating it would be at best redundant. Not v, app_id, seq or
// issued_at, which the new document sets itself.
func mergeStoredPolicy(stored any) map[string]any {
	doc := map[string]any{}
	m, ok := stored.(map[string]any)
	if !ok {
		return doc
	}
	for _, key := range []string{"dependencies", "allowed_callers", "constellation"} {
		if v, ok := m[key]; ok && v != nil {
			if raw, err := json.Marshal(v); err == nil {
				doc[key] = json.RawMessage(raw)
			}
		}
	}
	for _, key := range []string{"owners", "domains", "metrics_readers"} {
		list, ok := m[key].([]any)
		if !ok {
			continue
		}
		out := make([]string, 0, len(list))
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			doc[key] = out
		}
	}
	return doc
}

// maxPolicyDomains matches what the runtime accepts in one document.
const maxPolicyDomains = 20

// normalisePolicyDomains lower-cases, de-duplicates and checks the hostnames
// for the policy's "domains": plain DNS names the enclave can obtain a
// certificate for over TLS-ALPN-01, so no wildcard (that needs DNS-01).
func normalisePolicyDomains(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if h == "" {
			continue
		}
		if strings.Contains(h, "*") {
			return nil, fmt.Errorf("%q: wildcards are not supported; list each hostname", raw)
		}
		if strings.Contains(h, "://") || strings.ContainsAny(h, "/: ") || !strings.Contains(h, ".") {
			return nil, fmt.Errorf("%q is not a hostname such as app.example.com", raw)
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if len(out) > maxPolicyDomains {
		return nil, fmt.Errorf("at most %d hostnames per policy", maxPolicyDomains)
	}
	return out, nil
}

// policySummary describes a policy document in the words the approver's
// wallet shows above the Approve button: who may call the app, from which
// machines, which apps it depends on, and any change of owners or approver.
// The digest the wallet binds stays the truth; this makes a widened caller
// list visible before the tap instead of hiding it behind a hash.
func policySummary(doc map[string]any) string {
	return policySummaryNamed(doc, nil)
}

// policySummaryNamed is policySummary with the apps it lists named: nameOf
// answers an app id with its name, or "" when it has none, and an app without
// a name keeps its short id. A nil nameOf names nothing.
func policySummaryNamed(doc map[string]any, nameOf func(appID string) string) string {
	var lines []string
	type entries struct {
		Entries []struct {
			AppID string `json:"app_id"`
		} `json:"entries"`
		Platforms []string `json:"platforms"`
	}
	read := func(key string) (entries, bool) {
		var e entries
		raw, ok := doc[key].(json.RawMessage)
		if !ok {
			return e, false
		}
		return e, json.Unmarshal(raw, &e) == nil
	}
	short := func(ids []string) string {
		var out []string
		for i, id := range ids {
			if i == 3 {
				out = append(out, "…")
				break
			}
			id = strings.ReplaceAll(id, "-", "")
			if len(id) > 8 {
				id = id[:8] + "…"
			}
			out = append(out, id)
		}
		return strings.Join(out, ", ")
	}
	// Apps by name, where one is known. Names are longer than short ids and
	// mean more, so up to six are listed rather than three.
	appList := func(ids []string) string {
		if nameOf == nil {
			return short(ids)
		}
		var out []string
		for i, id := range ids {
			if i == 6 {
				out = append(out, "…")
				break
			}
			name := strings.TrimSpace(nameOf(id))
			if name == "" {
				name = short([]string{id})
			}
			out = append(out, name)
		}
		return strings.Join(out, ", ")
	}
	count := func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}

	if c, ok := read("allowed_callers"); ok {
		var apps []string
		anyApp := false
		for _, e := range c.Entries {
			if e.AppID == "*" {
				anyApp = true
			} else {
				apps = append(apps, e.AppID)
			}
		}
		var who string
		switch {
		case anyApp && len(apps) > 0:
			who = fmt.Sprintf("any attested app (and %s named: %s)", count(len(apps), "app", "apps"), appList(apps))
		case anyApp:
			who = "any attested app"
		case len(apps) > 0:
			who = fmt.Sprintf("%s (%s)", count(len(apps), "app", "apps"), appList(apps))
		default:
			who = "no app"
		}
		where := "on any machine"
		if len(c.Platforms) > 0 {
			where = fmt.Sprintf("on %s (%s)", count(len(c.Platforms), "machine", "machines"), short(c.Platforms))
		}
		lines = append(lines, "Callers: "+who+", "+where)
	} else {
		lines = append(lines, "Callers: none listed")
	}
	if d, ok := read("dependencies"); ok && len(d.Entries) > 0 {
		var apps []string
		for _, e := range d.Entries {
			apps = append(apps, e.AppID)
		}
		lines = append(lines, fmt.Sprintf("Depends on: %s (%s)", count(len(apps), "app", "apps"), appList(apps)))
	}
	if owners, ok := doc["owners"].([]string); ok && len(owners) > 0 {
		lines = append(lines, "Owners: "+count(len(owners), "subject", "subjects")+" ("+short(owners)+")")
	}
	if names, ok := doc["domains"].([]string); ok {
		if len(names) > 0 {
			lines = append(lines, "Serves directly, with its own certificate: "+strings.Join(names, ", "))
		} else {
			lines = append(lines, "Serves no hostname directly")
		}
	}
	if readers, ok := doc["metrics_readers"].([]string); ok {
		if len(readers) > 0 {
			lines = append(lines, "Usage dashboard readers, besides the owners: "+strings.Join(readers, ", "))
		} else {
			lines = append(lines, "Only the owners can read the usage dashboard")
		}
	}
	if approver, ok := doc["approver"].(string); ok && approver != "" {
		lines = append(lines, "Hands approval of future policies to "+short([]string{approver}))
	}
	return strings.Join(lines, "\n")
}
