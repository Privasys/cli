// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"strings"
	"testing"
)

// The documents in force are counted after the bound ones: one that would
// take the batch over the cap is left out of its own entry only, and the
// caller's context is not changed.
func TestBatchContextsCapTheDocumentsInForce(t *testing.T) {
	big := strings.Repeat("x", MaxCurrentDocumentBytes)
	apps := []AppPolicyApproval{
		{Context: approvalContext{"app_name": "a", ContextCurrentDocument: big}},
		{Context: approvalContext{"app_name": "b", ContextCurrentDocument: big}},
		{Context: approvalContext{"app_name": "c"}},
	}
	total := appPolicyBatchMaxDocumentBytes - MaxCurrentDocumentBytes - 1
	got := batchContexts(apps, total)
	if got[0][ContextCurrentDocument] != big {
		t.Fatal("the first document in force was left out although it fits")
	}
	if _, ok := got[1][ContextCurrentDocument]; ok || got[1]["app_name"] != "b" {
		t.Fatalf("second entry %v", got[1])
	}
	if _, ok := apps[1].Context[ContextCurrentDocument]; !ok {
		t.Fatal("the caller's context was changed")
	}
	if got[2]["app_name"] != "c" {
		t.Fatalf("third entry %v", got[2])
	}
}
