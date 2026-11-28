// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestUpdatePolicyApproval(t *testing.T) {
	ids := []PinnedIdentity{fakeIdentity(t, 1), fakeIdentity(t, 2)}
	policy := json.RawMessage(`{"operations":[],"version":2}`)
	current := json.RawMessage(`{"operations":[],"version":1,"requires":[]}`)
	// Always update_policy_from, binding both policies, whatever the members
	// advertise.
	f, err := UpdatePolicyApproval("apps.privasys.org/x/data", 4, ids, policy, current, "aud", nil)
	if err != nil {
		t.Fatalf("a valid policy approval was refused: %v", err)
	}
	pd, _ := vault.PolicyDigestJSON(policy)
	curPD, _ := vault.PolicyDigestJSON(current)
	want, _ := vault.UpdatePolicyFromTarget(curPD, pd)
	if f.Operation != vault.BindUpdatePolicyFrom || f.Target != want || f.PolicyVersion != 4 || string(f.CurrentPolicy) != string(current) {
		t.Fatalf("update_policy_from approval: %+v", f)
	}
	// The binding privasys.id returns for it is accepted.
	now := time.Now()
	ans, _ := json.Marshal(honestAnswer(t, f, now))
	if _, _, err := verifyApprovalV2(f, ans, now); err != nil {
		t.Fatalf("the honest update_policy_from binding was refused: %v", err)
	}
	if _, err := UpdatePolicyApproval("h", 4, ids, json.RawMessage(`{"a":1,"a":2}`), current, "aud", nil); err == nil {
		t.Fatal("an unreadable policy was accepted")
	}
	if _, err := UpdatePolicyApproval("h", 4, ids, policy, nil, "aud", nil); err == nil {
		t.Fatal("update_policy_from without the current policy was built")
	}

	// check() refuses a target not computed from the policies it carries.
	bad := f
	bad.Target = pd
	if bad.check() == nil {
		t.Fatal("an update_policy_from with the update_policy target passed")
	}
	stray := f
	stray.Operation, stray.Target = vault.BindUpdatePolicy, pd
	if stray.check() == nil {
		t.Fatal("an update_policy carrying a current policy passed")
	}
}
