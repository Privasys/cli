// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// A batch holding a retire_tee holds only retire_tee and update_policy
// entries, of one app's keys; retire_tee is batchable, promote batches are
// untouched.
func TestCheckRetireBatch(t *testing.T) {
	app := "apps.privasys.org/" + strings.Repeat("ab", 16)
	other := "apps.privasys.org/" + strings.Repeat("cd", 16)
	e := func(op vault.BindingOp, h string) ApprovalV2 { return ApprovalV2{Operation: op, Handle: h} }
	ok := [][]ApprovalV2{
		{e(vault.BindRetireTee, app+"/f5/derive"), e(vault.BindRetireTee, app+"/anchors/a")},
		{e(vault.BindRetireTee, app+"/f5/derive"), e(vault.BindUpdatePolicyFrom, app+"/storage-kek/v1")},
		{e(vault.BindPromote, app+"/f5/derive"), e(vault.BindPromote, other+"/f5/derive")},
	}
	for i, b := range ok {
		if err := checkRetireBatch(b); err != nil {
			t.Errorf("ok %d: %v", i, err)
		}
	}
	bad := map[string][]ApprovalV2{
		"with a promote":        {e(vault.BindRetireTee, app+"/f5/derive"), e(vault.BindPromote, app+"/anchors/a")},
		"two apps":              {e(vault.BindRetireTee, app+"/f5/derive"), e(vault.BindRetireTee, other+"/f5/derive")},
		"not an app key":        {e(vault.BindRetireTee, "platform/manager/data/x")},
		"short app id":          {e(vault.BindRetireTee, "apps.privasys.org/abc/f5/derive")},
		"upper-case app id":     {e(vault.BindRetireTee, "apps.privasys.org/"+strings.Repeat("AB", 16)+"/f5/derive")},
		"with an update_policy": {e(vault.BindRetireTee, app+"/f5/derive"), e(vault.BindUpdatePolicy, app+"/storage-kek/v1")},
		"with a delete_after":   {e(vault.BindRetireTee, app+"/f5/derive"), e(vault.BindDeleteAfter, app+"/anchors/a")},
	}
	for name, b := range bad {
		if checkRetireBatch(b) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !batchableV2(vault.BindRetireTee) {
		t.Error("retire_tee is not batchable")
	}
}
