// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/cli/internal/api"
)

func draftDir() *api.VaultDirectory {
	return &api.VaultDirectory{ID: tGroup, Name: "prod-v0.44.0", Threshold: 2,
		Members: []api.VaultMember{{ID: "c", Name: "lon-54304", Endpoint: "10.0.0.3:54304"}, {ID: "d", Name: "rbx-54304", Endpoint: "10.0.0.4:54304"}},
		Lost:    []api.VaultMember{{ID: "a", Name: "paris-54304", Endpoint: "10.0.0.1:54304", LostAt: tLostAt}, {ID: "b", Name: "montreal-54304", Endpoint: "10.0.0.2:54304", LostAt: tLostAt}},
	}
}

// A drafted statement has exactly the ten fields, names a lost member, keeps
// the members that are not lost, and passes the checks a count applies.
func TestDraftDestroyedStatement(t *testing.T) {
	at := time.Unix(tLostAt.Unix()+3600, 0)
	b, err := DraftDestroyedStatement(draftDir(), DraftDestroyed{Endpoint: "10.0.0.1:54304", Evidence: "par-1 reinstalled empty", Now: at})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "endpoint,evidence,group_id,group_name,member_id,member_name,remaining,stated_at,type,v" {
		t.Fatalf("fields %v", keys)
	}
	if !strings.Contains(string(b), `"member_id":"unknown"`) || !strings.Contains(string(b), `"member_name":"paris-54304"`) ||
		!strings.Contains(string(b), `"remaining":[{"name":"lon-54304","endpoint":"10.0.0.3:54304"},{"name":"rbx-54304","endpoint":"10.0.0.4:54304"}]`) {
		t.Fatalf("statement %s", b)
	}
	// Signed the way the owner's step-up signs it, it counts.
	s := newSigner(t)
	sum := sha256.Sum256(b)
	op, _ := DestroyedBinding(tGroup, "unknown", hex.EncodeToString(sum[:]), "oidc:0:"+tOwner, "n1", at.Unix()+300)
	tok := s.token(t, map[string]interface{}{"iss": tIssuer, "sub": tOwner, "aud": tAudience, "amr": []string{"webauthn"},
		"iat": at.Unix() + 20, "exp": at.Unix() + 300, "nonce": "n1", "vault_op": op})
	got, refused := VerifyDestroyedMarks([]DestroyedMark{{Statement: b, ApprovalToken: tok}}, check(s))
	if len(got) != 1 || len(refused) != 0 {
		t.Fatalf("a drafted statement: counted %v, refused %v", got, refused)
	}

	w, err := DraftDestroyedStatement(draftDir(), DraftDestroyed{Endpoint: "10.0.0.1:54304", Evidence: "it came back", Withdraw: true, Now: at})
	if err != nil || !strings.Contains(string(w), `"type":"privasys-member-destroyed-withdrawn"`) {
		t.Fatalf("withdrawal %s %v", w, err)
	}
	for name, in := range map[string]DraftDestroyed{
		"a live member":         {Endpoint: "10.0.0.3:54304", Evidence: "x", Now: at},
		"not in the group":      {Endpoint: "10.9.9.9:1", Evidence: "x", Now: at},
		"no evidence":           {Endpoint: "10.0.0.1:54304", Evidence: " ", Now: at},
		"evidence on two lines": {Endpoint: "10.0.0.1:54304", Evidence: "a\nb", Now: at},
	} {
		if _, err := DraftDestroyedStatement(draftDir(), in); err == nil {
			t.Errorf("%s: drafted", name)
		}
	}
}

// privasys.id's answer must bind exactly the statement asked for.
func TestCheckDestroyedAnswer(t *testing.T) {
	now := time.Unix(1796800000, 0)
	b, _ := DraftDestroyedStatement(draftDir(), DraftDestroyed{Endpoint: "10.0.0.1:54304", Evidence: "x", Now: now})
	var st destroyedStatement
	_ = json.Unmarshal(b, &st)
	handle := "group:" + tGroup + ":member:unknown"
	sum := sha256.Sum256(b)
	target := hex.EncodeToString(sum[:])
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	answer := func(mut func(a map[string]interface{}, bd map[string]interface{})) []byte {
		bd := map[string]interface{}{"members": []string{}, "op": OpMemberDestroyed, "handle": handle, "target": target,
			"policy_version": 1, "approver": "oidc:0:" + tOwner, "holder_head": "-", "nonce": nonce, "exp": now.Unix() + 300}
		a := map[string]interface{}{"binding": bd}
		if mut != nil {
			mut(a, bd)
		}
		op, _ := DestroyedBinding(tGroup, "unknown", bd["target"].(string), bd["approver"].(string), bd["nonce"].(string), bd["exp"].(int64))
		if _, set := a["vault_op"]; !set {
			a["vault_op"] = op
		}
		if _, set := a["publicKey"]; !set {
			a["publicKey"] = map[string]string{"challenge": op}
		}
		out, _ := json.Marshal(a)
		return out
	}
	if _, _, err := checkDestroyedAnswer(st, handle, target, answer(nil), now); err != nil {
		t.Fatalf("a good answer: %v", err)
	}
	for name, mut := range map[string]func(a, bd map[string]interface{}){
		"vaults named":     func(_, bd map[string]interface{}) { bd["members"] = []string{strings.Repeat("a", 64)} },
		"another op":       func(_, bd map[string]interface{}) { bd["op"] = "app_policy" },
		"another handle":   func(_, bd map[string]interface{}) { bd["handle"] = "group:x:member:unknown" },
		"another target":   func(_, bd map[string]interface{}) { bd["target"] = strings.Repeat("0", 64) },
		"another version":  func(_, bd map[string]interface{}) { bd["policy_version"] = 2 },
		"a holder":         func(_, bd map[string]interface{}) { bd["holder_head"] = "abc" },
		"not an owner":     func(_, bd map[string]interface{}) { bd["approver"] = "holder:0:x" },
		"expired":          func(_, bd map[string]interface{}) { bd["exp"] = now.Unix() - 1 },
		"too long":         func(_, bd map[string]interface{}) { bd["exp"] = now.Unix() + 3600 },
		"a short nonce":    func(_, bd map[string]interface{}) { bd["nonce"] = "abc" },
		"another vault_op": func(a, _ map[string]interface{}) { a["vault_op"] = "AAAA" },
		"another challenge": func(a, _ map[string]interface{}) {
			a["publicKey"] = map[string]string{"challenge": "AAAA"}
		},
	} {
		if _, _, err := checkDestroyedAnswer(st, handle, target, answer(mut), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
