// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// vaultApprovalAudience is the audience to ask the identity provider for, for
// an approval the control plane forwards to vaults that accept reported (""
// from an older control plane: the platform's own audience). A platform other
// than production never asks for the production audience: that token would be
// valid on production, and it would go to that platform's control plane.
func vaultApprovalAudience(reported string) (string, error) {
	platform := auth.CurrentPlatformAudience()
	if reported == "" {
		return platform, nil
	}
	if platform != auth.PlatformAudience && reported == auth.PlatformAudience {
		return "", fmt.Errorf("this key is on vaults that accept only production (%s) tokens, which never go to the %s platform: "+
			"its key must move to that platform's vaults first", auth.PlatformAudience, platform)
	}
	return reported, nil
}

// approvalOp is one operation the owner approves: what it binds, and how to
// carry it out with the token issued for it.
type approvalOp struct {
	secrets.BatchEntry
	// Audience is the aud of the token the operation needs: the audience of
	// the vaults (a promote) or of the app's platform (a policy). One batch
	// approval yields tokens of one audience.
	Audience string
	Name     string // what the owner recognises: the app or the enclave
	Kind     string // what kind of key or document this is
	// Admitted says the key already admits what was staged (the vaults
	// accepted it without a promote): nothing to approve or carry out.
	Admitted bool
	// V2 is the binding v2 approval to ask for, set when the key's policy
	// gates the operation on a step-up. Unset on a promote, the key asks for
	// none and the promote is carried out on the owner's bearer with no
	// approval; unset on an app policy document, the plain approval
	// (BatchEntry) is asked for, which the app's enclave checks.
	V2 *secrets.ApprovalV2
	// App is set on an app policy document: its approval names no vaults and
	// carries the document (wire formats §16), and is never batched with a
	// vault operation.
	App *secrets.AppPolicyApproval
	// Apply carries the operation out. It returns a note for the report.
	Apply func(ctx context.Context, token string) (string, error)
	// Notes are lines the owner reads before approving, on the terminal and
	// in a dry run: what the operation does beyond its digest.
	Notes []string
}

// approvalTarget prepares the operations of one key holder. Preparing runs
// again for what is left after a partial failure, because a vault may have
// moved on from the policy version the first attempt bound.
type approvalTarget struct {
	Name    string
	Prepare func(ctx context.Context) ([]*approvalOp, error)
	// Preview lists the operations without changing anything, for a target
	// whose Prepare does: a dry run must not leave staged profiles on real keys.
	Preview func(ctx context.Context) ([]approvalPreview, error)
}

// approvalPreview is an operation a real run would carry out.
type approvalPreview struct {
	Kind    string
	Enclave string
	App     string
	Version string
	Handle  string
}

// approvalRun approves and carries out a list of operations.
type approvalRun struct {
	Label    string
	Issuer   string
	Targets  []approvalTarget
	Parallel int
	DryRun   bool
	OneByOne bool

	Bearer func(ctx context.Context) (string, error)
	// Refresh renews whatever the operations authenticate with, since the
	// owner's reading time may have outlasted the session's token.
	Refresh func(ctx context.Context) error
	// Ask offers a new approval for what is left after a partial failure.
	Ask  func(prompt string) (bool, error)
	Open secrets.BrowserOpener
	Out  io.Writer

	targetKeys [][]string // the operations each target prepared first time
}

type approvalResult struct {
	op   *approvalOp
	note string
	err  error
}

// Run returns nil only when every operation succeeded: a host roll must not
// continue to the swap otherwise.
func (r *approvalRun) Run(ctx context.Context) error {
	if r.DryRun && r.canPreview() {
		return r.preview(ctx)
	}
	var left map[string]bool // nil on the first attempt: everything
	for {
		ops, err := r.prepare(ctx, left)
		if err != nil {
			return err
		}
		if len(ops) == 0 {
			return errors.New("nothing to approve")
		}
		if r.DryRun {
			r.printOperations(ops)
			return nil
		}
		r.printNotes(ops)
		// A key that already admits the release needs no tap and is not a failure.
		// A promote on a key whose policy asks for no step-up needs no tap
		// either: its vaults take the owner's own bearer, so it is carried out
		// with that, and the wallet is not asked for an approval nobody checks.
		var needed, unapproved []*approvalOp
		var results []approvalResult
		for _, op := range ops {
			switch {
			case op.Admitted:
				results = append(results, approvalResult{op: op, note: "already admits it, nothing to approve"})
			case needsNoApproval(op):
				unapproved = append(unapproved, op)
			default:
				needed = append(needed, op)
			}
		}
		if len(needed) > 0 {
			if !r.OneByOne && len(needed) > secrets.MaxBatchEntries {
				return fmt.Errorf("%d operations exceed the %d one approval may cover: leave some out, or use --one-by-one", len(needed), secrets.MaxBatchEntries)
			}
			applied, err := r.approveAndApply(ctx, needed)
			if errors.Is(err, secrets.ErrDeclined) {
				// The owner said no: report what one-by-one already did, offer
				// nothing. The promotes that need no approval were not carried
				// out either.
				if len(applied) > 0 {
					r.report(append(results, applied...))
				}
				return err
			}
			if err != nil {
				// Say what was carried out before the error, if anything was.
				if len(applied) > 0 {
					r.report(append(results, applied...))
				}
				return err
			}
			results = append(results, applied...)
		}
		// The promotes that need no approval go last, once every approval has
		// been given, so a decline or a refused approval leaves them untouched
		// too and "nothing was promoted" stays true.
		if len(unapproved) > 0 {
			var err error
			if r.Refresh != nil {
				err = r.Refresh(ctx)
			}
			var applied []approvalResult
			if err == nil {
				applied, err = r.applyUnapproved(ctx, unapproved)
			}
			if err != nil {
				// The approved operations already ran: say so before the error.
				if len(results) > 0 {
					r.report(results)
				}
				return err
			}
			results = append(results, applied...)
		}
		failed := r.report(results)
		if len(failed) == 0 {
			return nil
		}
		summary := fmt.Errorf("%d of %d operations failed; do not continue until every one has succeeded", len(failed), len(results))
		prompt := fmt.Sprintf("Try the %d left again?", len(failed))
		if len(needed) > 0 {
			prompt = fmt.Sprintf("Start a new approval for the %d left?", len(failed))
		}
		ok, askErr := r.Ask(prompt)
		if askErr != nil || !ok {
			return summary
		}
		left = failed
	}
}

func (r *approvalRun) canPreview() bool {
	for _, t := range r.Targets {
		if t.Preview == nil {
			return false
		}
	}
	return len(r.Targets) > 0
}

// preview lists what a real run would do, reading only.
func (r *approvalRun) preview(ctx context.Context) error {
	type listed struct {
		ops []approvalPreview
		err error
	}
	results := make([]listed, len(r.Targets))
	r.forEach(len(r.Targets), func(i int) {
		results[i].ops, results[i].err = r.Targets[i].Preview(ctx)
	})
	var ops []approvalPreview
	var problems []string
	for i, res := range results {
		if res.err != nil {
			problems = append(problems, fmt.Sprintf("  %s: %v", r.Targets[i].Name, res.err))
		}
		ops = append(ops, res.ops...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d could not be listed:\n%s", len(problems), strings.Join(problems, "\n"))
	}
	fmt.Fprintf(r.Out, "\n%s: a real run would carry out %d operations (those whose key asks for a step-up under one approval)\n", output.VisibleLine(r.Label), len(ops))
	for _, op := range ops {
		fmt.Fprintf(r.Out, "\n  %s\n", op.Kind)
		for _, field := range [][2]string{{"enclave", op.Enclave}, {"app", op.App}, {"version id", op.Version}, {"handle", op.Handle}} {
			if field[1] != "" {
				fmt.Fprintf(r.Out, "    %-11s %s\n", field[0], output.VisibleLine(field[1]))
			}
		}
	}
	if len(ops) > secrets.MaxBatchEntries {
		fmt.Fprintf(r.Out, "\nThat is more than the %d one approval may cover: leave some out, or use --one-by-one.\n", secrets.MaxBatchEntries)
	}
	fmt.Fprintln(r.Out, "\nNothing was staged, approved or promoted. Digests and policy versions appear only at the real run, once each key is staged.")
	return nil
}

// prepare runs every target, bounded, and keeps the operations still left. One
// target that cannot be prepared stops the run before anyone is asked to approve.
func (r *approvalRun) prepare(ctx context.Context, left map[string]bool) ([]*approvalOp, error) {
	type prepared struct {
		ops []*approvalOp
		err error
	}
	if r.targetKeys == nil {
		r.targetKeys = make([][]string, len(r.Targets))
	}
	// A target whose operations all succeeded is left alone on a retry.
	stillLeft := func(i int) bool {
		if left == nil {
			return true
		}
		for _, key := range r.targetKeys[i] {
			if left[key] {
				return true
			}
		}
		return false
	}
	results := make([]prepared, len(r.Targets))
	r.forEach(len(r.Targets), func(i int) {
		if stillLeft(i) {
			results[i].ops, results[i].err = r.Targets[i].Prepare(ctx)
		}
	})
	var ops []*approvalOp
	var problems []string
	for i, res := range results {
		if res.err != nil {
			problems = append(problems, fmt.Sprintf("  %s: %v", r.Targets[i].Name, res.err))
			continue
		}
		for _, op := range res.ops {
			if left == nil {
				r.targetKeys[i] = append(r.targetKeys[i], op.Key())
			}
			if left == nil || left[op.Key()] {
				ops = append(ops, op)
			}
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("%d could not be prepared, so nothing was approved:\n%s", len(problems), strings.Join(problems, "\n"))
	}
	return ops, nil
}

func (r *approvalRun) approveAndApply(ctx context.Context, ops []*approvalOp) ([]approvalResult, error) {
	r.printSummary(ops)
	if r.OneByOne {
		return r.applyOneByOne(ctx, ops)
	}
	// One approval per audience: the identity provider issues a batch's tokens
	// for one audience, and the operations may go to vaults of different ones.
	// And one per vault build: the Wallet approves the vaults of one published
	// release at a time, so keys on groups of different builds are asked apart.
	groups := groupByAudience(ops)
	if n := v2Builds(groups); n > 1 {
		fmt.Fprintf(r.Out, "\nThe keys are on vaults of %d different builds: one approval for each.\n", n)
	}
	var done []approvalResult
	for g, group := range groups {
		if len(groups) > 1 {
			fmt.Fprintf(r.Out, "\nApproval %d of %d (%d operations, audience %s)\n", g+1, len(groups), len(group), group[0].Audience)
		}
		results, err := r.approveBatch(ctx, group)
		if errors.Is(err, secrets.ErrBatchUnavailable) {
			fmt.Fprintf(r.Out, "%s: approving one by one.\n", output.Clean(err.Error()))
			r.OneByOne = true
			var rest []*approvalOp
			for _, gr := range groups[g:] {
				rest = append(rest, gr...)
			}
			more, err := r.applyOneByOne(ctx, rest)
			return append(done, more...), err
		}
		if errors.Is(err, secrets.ErrDeclined) {
			if len(done) == 0 {
				return nil, fmt.Errorf("%w: nothing was promoted or changed", err)
			}
			return done, fmt.Errorf("%w at approval %d of %d: the %d operations approved before it were carried out, the rest were not",
				err, g+1, len(groups), len(done))
		}
		if err != nil {
			return done, err
		}
		done = append(done, results...)
	}
	return done, nil
}

// groupByAudience splits ops by audience, by kind of approval (one batch is
// of binding v2 approvals or of plain ones), and, for binding v2, by the
// build of the vaults the operation names, keeping their order.
func groupByAudience(ops []*approvalOp) [][]*approvalOp {
	var groups [][]*approvalOp
	at := map[string]int{}
	for _, op := range ops {
		key := op.Audience
		if op.V2 != nil {
			key += "\x00v2\x00" + v2Build(op.V2)
		}
		if op.App != nil {
			key += "\x00app"
		}
		i, ok := at[key]
		if !ok {
			i = len(groups)
			at[key] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], op)
	}
	return groups
}

// v2Build names the builds of the vaults a binding v2 approval names.
var v2Build = func(a *secrets.ApprovalV2) string { return a.VaultBuilds() }

// v2Builds counts the distinct vault builds among the groups' binding v2
// approvals.
func v2Builds(groups [][]*approvalOp) int {
	seen := map[string]bool{}
	for _, g := range groups {
		if len(g) > 0 && g[0].V2 != nil {
			seen[v2Build(g[0].V2)] = true
		}
	}
	return len(seen)
}

// approveBatch asks for one batch approval of ops (all of one audience) and
// carries them out.
func (r *approvalRun) approveBatch(ctx context.Context, ops []*approvalOp) ([]approvalResult, error) {
	bearer, err := r.Bearer(ctx)
	if err != nil {
		return nil, err
	}
	var batch *secrets.Batch
	if ops[0].App != nil {
		apps := make([]secrets.AppPolicyApproval, len(ops))
		for i, op := range ops {
			apps[i] = *op.App
		}
		batch, err = secrets.BeginAppPolicyBatch(ctx, r.Issuer, bearer, r.Label, ops[0].Audience, apps)
	} else if v2Group(ops) {
		entries := make([]secrets.ApprovalV2, len(ops))
		for i, op := range ops {
			entries[i] = *op.V2
		}
		batch, err = secrets.BeginBatchV2(ctx, r.Issuer, bearer, r.Label, ops[0].Audience, entries)
	} else {
		entries := make([]secrets.BatchEntry, len(ops))
		for i, op := range ops {
			entries[i] = op.BatchEntry
		}
		batch, err = secrets.BeginBatch(ctx, r.Issuer, bearer, r.Label, ops[0].Audience, entries)
	}
	if err != nil {
		return nil, err
	}
	secrets.ShowBatch(r.Out, batch)
	tokens, err := secrets.CollectBatchTokens(ctx, r.Issuer, bearer, batch)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(r.Out, "Approved.")
	if r.Refresh != nil {
		if err := r.Refresh(ctx); err != nil {
			return nil, err
		}
	}
	// The window started at begin: whatever is not done by exp cannot succeed.
	applyCtx, cancel := context.WithDeadline(ctx, time.Unix(batch.Exp, 0))
	defer cancel()
	results := make([]approvalResult, len(ops))
	r.forEach(len(ops), func(i int) {
		note, err := ops[i].Apply(applyCtx, tokens[ops[i].Key()])
		results[i] = approvalResult{op: ops[i], note: note, err: err}
	})
	return results, nil
}

func (r *approvalRun) applyOneByOne(ctx context.Context, ops []*approvalOp) ([]approvalResult, error) {
	results := make([]approvalResult, len(ops))
	for i, op := range ops {
		results[i] = approvalResult{op: op}
		bearer, err := r.Bearer(ctx)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(r.Out, "\n[%d/%d] %s: %s\n", i+1, len(ops), op.Kind, output.VisibleLine(op.Name))
		var token string
		if op.App != nil {
			token, err = secrets.RequestAppPolicyApproval(ctx, r.Issuer, bearer, *op.App, r.Open, r.Out)
		} else if op.V2 != nil {
			token, err = secrets.RequestApprovalV2(ctx, r.Issuer, bearer, *op.V2, r.Open, r.Out)
		} else {
			token, err = secrets.RequestStepUpViaBrowserFor(ctx, r.Issuer, bearer, op.Audience, op.Operation, op.Handle,
				op.MeasurementDigest, uint32(op.PolicyVersion), op.Context, r.Open, r.Out)
		}
		if errors.Is(err, secrets.ErrDeclined) {
			msg := "nothing was promoted or changed"
			if i > 0 {
				msg = fmt.Sprintf("the %d before it were carried out, it and the %d after it were not", i, len(ops)-i-1)
			}
			return results[:i], fmt.Errorf("%w at %s %s: %s", err, op.Kind, op.Name, msg)
		}
		if err != nil {
			results[i].err = err
			continue
		}
		if r.Refresh != nil {
			if err := r.Refresh(ctx); err != nil {
				return nil, err
			}
		}
		results[i].note, results[i].err = op.Apply(ctx, token)
	}
	return results, nil
}

// needsNoApproval says op is a vault promote on a key whose policy asks for no
// step-up (no binding v2 approval was built for it). Any other operation
// without one, an app policy document, keeps its approval: the app's enclave
// checks it.
func needsNoApproval(op *approvalOp) bool {
	return op.V2 == nil && op.Operation == "promote"
}

// applyUnapproved carries out operations that need no approval, with the
// owner's own bearer.
func (r *approvalRun) applyUnapproved(ctx context.Context, ops []*approvalOp) ([]approvalResult, error) {
	bearer, err := r.Bearer(ctx)
	if err != nil {
		return nil, err
	}
	results := make([]approvalResult, len(ops))
	r.forEach(len(ops), func(i int) {
		results[i] = approvalResult{op: ops[i]}
		note, err := ops[i].Apply(ctx, bearer)
		if err == nil {
			note = "no approval needed (the key asks for none); " + note
		}
		results[i].note, results[i].err = note, err
	})
	return results, nil
}

// forEach runs fn for 0..n-1 with at most Parallel running at once.
func (r *approvalRun) forEach(n int, fn func(i int)) {
	limit := r.Parallel
	if limit < 1 {
		limit = 1
	}
	slots := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		slots <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-slots }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

func (r *approvalRun) printSummary(ops []*approvalOp) {
	fmt.Fprintf(r.Out, "\n%s: %d operations\n", output.VisibleLine(r.Label), len(ops))
	for _, op := range ops {
		fmt.Fprintf(r.Out, "  %-20s %s\n", op.Kind, output.VisibleLine(op.Name))
	}
}

// printOperations shows exactly what an approval would bind.
func (r *approvalRun) printOperations(ops []*approvalOp) {
	fmt.Fprintf(r.Out, "\n%s: %d operations, none approved\n", output.VisibleLine(r.Label), len(ops))
	for _, op := range ops {
		name, handle := output.VisibleLine(op.Name), output.VisibleLine(op.Handle)
		if op.Admitted {
			fmt.Fprintf(r.Out, "\n  %s: %s\n    handle              %s\n    already admits it, nothing to approve\n", op.Kind, name, handle)
			continue
		}
		fmt.Fprintf(r.Out, "\n  %s: %s\n    operation           %s\n    handle              %s\n    measurement_digest  %s\n    policy_version      %d\n",
			op.Kind, name, op.Operation, handle, output.VisibleLine(op.MeasurementDigest), op.PolicyVersion)
		for _, n := range op.Notes {
			fmt.Fprintf(r.Out, "    %s\n", output.VisibleLine(n))
		}
	}
}

// printNotes prints, before anything is asked, each operation's notes under
// its name.
func (r *approvalRun) printNotes(ops []*approvalOp) {
	for _, op := range ops {
		for _, n := range op.Notes {
			fmt.Fprintf(r.Out, "%s: %s\n", output.VisibleLine(op.Name), output.VisibleLine(n))
		}
	}
}

// report prints every operation's outcome and returns the keys that failed.
func (r *approvalRun) report(results []approvalResult) map[string]bool {
	failed := map[string]bool{}
	fmt.Fprintln(r.Out)
	for _, res := range results {
		line := "ok    "
		detail := res.note
		if res.err != nil {
			line, detail = "FAILED", res.err.Error()
			failed[res.op.Key()] = true
		}
		if detail != "" {
			detail = ": " + detail
		}
		fmt.Fprintf(r.Out, "  %s %-20s %s%s\n", line, res.op.Kind, output.VisibleLine(res.op.Name), output.Visible(detail))
	}
	return failed
}

// readKeyApproval says whether a key's policy gates op on a step-up (binding
// 2, with the members' identities) or not (0). Tests replace it.
var readKeyApproval = func(ctx context.Context, issuer, audience string, t secrets.KeyTarget, op vault.Operation) (int, []secrets.PinnedIdentity, error) {
	t.Bearer, _ = auth.VaultTokenFor(ctx, issuer, audience)
	t.AttToken, _ = auth.AccessTokenForAudience(ctx, issuer, "attestation-server")
	binding, ids, _, err := secrets.KeyApproval(ctx, t, op)
	return binding, ids, err
}

// promoteV2 is the binding v2 approval of a promote when the key's policy
// gates promote on a step-up, or nil when it asks for none.
func promoteV2(ctx context.Context, issuer, audience string, t secrets.KeyTarget, digest string, policyVersion uint64, display map[string]string) (*secrets.ApprovalV2, error) {
	binding, ids, err := readKeyApproval(ctx, issuer, audience, t, vault.OpPromoteProfile)
	if err != nil || binding != 2 {
		return nil, err
	}
	shown, err := readPromoteProfiles(ctx, issuer, audience, t, digest, display)
	if err != nil {
		return nil, err
	}
	return &secrets.ApprovalV2{Operation: vault.BindPromote, Handle: t.Handle, Target: digest,
		PolicyVersion: policyVersion, Identities: ids, Audience: audience, Context: shown}, nil
}

// readPromoteProfiles is display with the profile a promote of digest
// approves and the key's live enclaves, read from its vaults
// (secrets.ReadPromoteProfiles), for the approver's wallet. Tests replace it.
var readPromoteProfiles = func(ctx context.Context, issuer, audience string, t secrets.KeyTarget, digest string, display map[string]string) (map[string]string, error) {
	t.Bearer, _ = auth.VaultTokenFor(ctx, issuer, audience)
	t.AttToken, _ = auth.AccessTokenForAudience(ctx, issuer, "attestation-server")
	target, policy, err := secrets.ReadPromoteProfiles(ctx, t, digest)
	if err != nil {
		return nil, err
	}
	return secrets.WithPromoteProfiles(display, target, policy)
}

// v2Group says whether ops (one group) are approved on binding v2.
func v2Group(ops []*approvalOp) bool { return len(ops) > 0 && ops[0].V2 != nil }
