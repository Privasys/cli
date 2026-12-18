// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/secrets"
)

// onV2 makes the keys in handles read as gating promote on a step-up (binding
// v2), the others as asking for none, for one test. Call it after newFakeRoll,
// which resets every key to no step-up.
func onV2(t *testing.T, handles ...string) {
	t.Helper()
	v2 := map[string]bool{}
	for _, h := range handles {
		v2[h] = true
	}
	prev := readKeyApproval
	readKeyApproval = func(_ context.Context, _, _ string, tgt secrets.KeyTarget, op vault.Operation) (int, []secrets.PinnedIdentity, error) {
		if op != vault.OpPromoteProfile {
			t.Errorf("asked about %s on a promote", op)
		}
		if v2[tgt.Handle] {
			return 2, nil, nil
		}
		return 0, nil, nil
	}
	t.Cleanup(func() { readKeyApproval = prev })
	prevProfiles := readPromoteProfiles
	readPromoteProfiles = func(_ context.Context, _, _ string, _ secrets.KeyTarget, _ string, display map[string]string) (map[string]string, error) {
		return display, nil
	}
	t.Cleanup(func() { readPromoteProfiles = prevProfiles })
}

func TestAKeyWithAStepUpIsPreparedForV2(t *testing.T) {
	f := newFakeRoll(t)
	onV2(t, aHandle)
	client := api.New(f.srv.URL, "admin")
	targets, err := releaseTargets(context.Background(), client, "", "enc-1", "m1", "tdx-v9", nil, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]*approvalOp{}
	for _, tg := range targets {
		ops, err := tg.Prepare(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range ops {
			seen[op.Handle] = op
		}
	}
	a := seen[aHandle]
	if a == nil || a.V2 == nil {
		t.Fatalf("the key with a step-up was not prepared for v2: %+v", a)
	}
	if a.V2.Operation != vault.BindPromote || a.V2.Handle != aHandle || a.V2.Target != a.MeasurementDigest ||
		a.V2.PolicyVersion != a.PolicyVersion || a.V2.Audience != a.Audience {
		t.Fatalf("the v2 approval does not bind the staged promote: %+v vs %+v", a.V2, a.BatchEntry)
	}
	for _, h := range []string{mgrHandle, bHandle, bCred} {
		if op := seen[h]; op != nil && op.V2 != nil {
			t.Errorf("%s, with no step-up, was prepared for v2", h)
		}
	}
}

func TestPlainAndV2AreApprovedSeparately(t *testing.T) {
	plainA := &approvalOp{BatchEntry: secrets.BatchEntry{Operation: "app-policy", Handle: "a"}, Audience: "aud"}
	v2b := &approvalOp{BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: "b"}, Audience: "aud", V2: &secrets.ApprovalV2{}}
	plainC := &approvalOp{BatchEntry: secrets.BatchEntry{Operation: "app-policy", Handle: "c"}, Audience: "aud"}
	groups := groupByAudience([]*approvalOp{plainA, v2b, plainC})
	if len(groups) != 2 || len(groups[0]) != 2 || groups[0][1] != plainC || len(groups[1]) != 1 || !v2Group(groups[1]) || v2Group(groups[0]) {
		t.Fatalf("groups: %+v", groups)
	}
}

// A manager key whose vaults the platform does not name cannot have its
// policy read, so nothing is prepared for it.
func TestAManagerKeyWithoutItsVaultsIsRefused(t *testing.T) {
	f := newFakeRoll(t)
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/admin/enclaves/enc-1/data-key/stage" {
			v := map[string]interface{}{"Success": true, "PendingID": 0, "PolicyVersion": 4}
			f.reply(w, map[string]interface{}{"handle": mgrHandle, "vaults": []interface{}{v, v}})
			return
		}
		f.serve(w, r)
	})
	client := api.New(f.srv.URL, "admin")
	_, err := prepareManagerKey(context.Background(), client, "", "enc-1", "m1", "tdx-v9", nil)
	if err == nil || !strings.Contains(err.Error(), "does not name the vaults") {
		t.Fatalf("err = %v", err)
	}
}

// Keys on vaults of different builds are approved apart: the Wallet approves
// the vaults of one published release at a time.
func TestV2ApprovalsAreSplitByVaultBuild(t *testing.T) {
	builds := map[*secrets.ApprovalV2]string{}
	saved := v2Build
	defer func() { v2Build = saved }()
	v2Build = func(a *secrets.ApprovalV2) string { return builds[a] }
	op := func(handle, build string) *approvalOp {
		a := &secrets.ApprovalV2{Handle: handle}
		builds[a] = build
		return &approvalOp{BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: handle}, Audience: "aud", V2: a}
	}
	mgr, app, cred := op("mgr", "273f90ce"), op("app", "3bad881b"), op("cred", "3bad881b")
	groups := groupByAudience([]*approvalOp{mgr, app, cred})
	if len(groups) != 2 || len(groups[0]) != 1 || groups[0][0] != mgr || len(groups[1]) != 2 || groups[1][1] != cred {
		t.Fatalf("groups: %+v", groups)
	}
	if n := v2Builds(groups); n != 2 {
		t.Fatalf("%d builds", n)
	}
	if groups := groupByAudience([]*approvalOp{app, cred}); len(groups) != 1 {
		t.Fatalf("one build split: %d", len(groups))
	}
}
