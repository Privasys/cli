// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// The answer privasys.id gives for the vault's published app_policy vector
// is accepted, and every altered answer is refused.
func TestAppPolicyAnswerIsCheckedAgainstTheVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../enclave-vaults-client/go/vault/testdata/app_approval_vectors.json")
	if err != nil {
		t.Skip("vectors not beside this checkout:", err)
	}
	var v struct {
		AppPolicy struct {
			AppID    string `json:"app_id"`
			Document string `json:"document"`
			Seq      uint64 `json:"seq"`
			Approver string `json:"approver"`
			Nonce    string `json:"nonce"`
			Exp      int64  `json:"exp"`
			VaultOp  string `json:"vault_op"`
		} `json:"app_policy"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	p := v.AppPolicy
	handle, target := vault.AppPolicyHandle(p.AppID), vault.AppPolicyTarget([]byte(p.Document))
	now := time.Unix(p.Exp-300, 0)
	answer := func(edit func(m map[string]any)) []byte {
		b := map[string]any{"members": []string{}, "op": "app_policy", "handle": handle, "target": target,
			"policy_version": p.Seq, "approver": p.Approver, "holder_head": "-", "nonce": p.Nonce, "exp": p.Exp}
		m := map[string]any{"binding": b, "vault_op": p.VaultOp, "publicKey": map[string]any{"challenge": p.VaultOp}}
		if edit != nil {
			edit(m)
		}
		out, _ := json.Marshal(m)
		return out
	}
	if _, op, err := verifyAppPolicyAnswer(handle, target, p.Seq, answer(nil), now); err != nil || op != p.VaultOp {
		t.Fatalf("the vector's answer was refused: %v", err)
	}
	for name, edit := range map[string]func(m map[string]any){
		"names vaults": func(m map[string]any) {
			m["binding"].(map[string]any)["members"] = []string{"1111111111111111111111111111111111111111111111111111111111111111"}
		},
		"another document":  func(m map[string]any) { m["binding"].(map[string]any)["target"] = vault.AppPolicyTarget([]byte("{}")) },
		"another seq":       func(m map[string]any) { m["binding"].(map[string]any)["policy_version"] = p.Seq + 1 },
		"a holder head":     func(m map[string]any) { m["binding"].(map[string]any)["holder_head"] = "ab" },
		"a wrong vault_op":  func(m map[string]any) { m["vault_op"] = "AAAA" },
		"a wrong challenge": func(m map[string]any) { m["publicKey"] = map[string]any{"challenge": "AAAA"} },
		"a vault operation": func(m map[string]any) { m["binding"].(map[string]any)["op"] = "delete" },
	} {
		if _, _, err := verifyAppPolicyAnswer(handle, target, p.Seq, answer(edit), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Expired, or too far ahead.
	if _, _, err := verifyAppPolicyAnswer(handle, target, p.Seq, answer(nil), time.Unix(p.Exp+1, 0)); err == nil {
		t.Error("an expired binding was accepted")
	}
	if _, _, err := verifyAppPolicyAnswer(handle, target, p.Seq, answer(nil), time.Unix(p.Exp-601, 0)); err == nil {
		t.Error("a binding more than 600 s ahead was accepted")
	}
}
