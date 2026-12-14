// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// The shared vector (container-app-attribute-verifier
// internal/vaultbind/genesis_test.go vectorStatement).
func vectorGenesis() GenesisStatement {
	app := "304e0fe6-2f80-473a-a8c7-68916de8db65"
	id := strings.ReplaceAll(app, "-", "")
	return GenesisStatement{
		AppID: app, ConstellationID: "c-test", Exp: 1797300600,
		Handles:     []string{"apps.privasys.org/" + id + "/anchors/issuance-0011223344556677", "apps.privasys.org/" + id + "/f5/derive"},
		ImageDigest: strings.Repeat("5a", 32),
		Members: []GenesisMember{
			{MemberID: strings.Repeat("11", 32), Endpoint: "198.51.100.1:54330"},
			{MemberID: strings.Repeat("22", 32), Endpoint: "198.51.100.2:54330"},
			{MemberID: strings.Repeat("33", 32), Endpoint: "198.51.100.3:54330"},
		},
		MRENCLAVE: strings.Repeat("6b", 32), N: 3,
		Nonce: "c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0",
	}
}

func TestGenesisVector(t *testing.T) {
	s := vectorGenesis()
	c, err := s.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"app_id":"304e0fe6-2f80-473a-a8c7-68916de8db65","constellation_id":"c-test","exp":1797300600,"handles":["apps.privasys.org/304e0fe62f80473aa8c768916de8db65/anchors/issuance-0011223344556677","apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive"],"image_digest":"` + strings.Repeat("5a", 32) + `","members":[{"endpoint":"198.51.100.1:54330","member_id":"` + strings.Repeat("11", 32) + `"},{"endpoint":"198.51.100.2:54330","member_id":"` + strings.Repeat("22", 32) + `"},{"endpoint":"198.51.100.3:54330","member_id":"` + strings.Repeat("33", 32) + `"}],"mrenclave":"` + strings.Repeat("6b", 32) + `","n":3,"nonce":"c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0"}`
	if string(c) != want {
		t.Fatalf("JCS\n%s\nwant\n%s", c, want)
	}
	target, err := s.Target()
	if err != nil || target != "7655a2f32c59fa4cec264f36e481695eaf2d883dcc7a139e47d28daf9d4070b3" {
		t.Fatalf("target %s %v", target, err)
	}
	b := vault.BindingV2{Members: s.MemberIDs(), Op: BindAvGenesis, Handle: s.AppID, Target: target,
		Approver: "oidc:0:owner-sub-example", Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300300}
	if op, err := bindingVaultOp(b); err != nil || op != "JV3fqds8xWNTOWqBkzpImMSzhsRw7aAMu61dQhZrI7o" {
		t.Fatalf("vault_op %s %v", op, err)
	}
}

// privasys.id's binding vector, as the verifier's TestBindingTextMatchesPrivasysID.
func TestGenesisBindingTextVector(t *testing.T) {
	members := []string{strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32), strings.Repeat("44", 32)}
	b := vault.BindingV2{Members: members, Op: BindAvGenesis, Handle: "304e0fe6-2f80-473a-a8c7-68916de8db65",
		Target:   "48fb69678efcf3bc2747467beeb1fe1d5986963db70f9ae878b782815d575e85",
		Approver: "oidc:0:owner-sub-example", Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300000}
	text, err := bindingText(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != "acEXDDAnEgjc06dzQTW5JlTuX8F4nsjyT5QHO2v2g8E" {
		t.Fatalf("vault_op %s", got)
	}
}

// The local text is the vault client's, line for line, for every operation
// the client builds: swap the op line and they must be equal.
func TestBindingTextMatchesClient(t *testing.T) {
	members := []string{strings.Repeat("22", 32), strings.Repeat("11", 32)}
	for _, op := range []vault.BindingOp{vault.BindPromote, vault.BindDelete, vault.BindUpdatePolicyFrom, vault.BindDeleteAfter} {
		b := vault.BindingV2{Members: members, Op: op, Handle: "h", Target: strings.Repeat("ab", 32), PolicyVersion: 7,
			Approver: "oidc:0:s", HolderHead: "", Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300000}
		want, err := b.Text()
		if err != nil {
			t.Fatal(err)
		}
		g := b
		g.Op = BindAvGenesis
		got, err := bindingText(g)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Replace(got, "\n"+string(BindAvGenesis)+"\n", "\n"+string(op)+"\n", 1) != want {
			t.Errorf("%s: local text differs\n%s\n---\n%s", op, got, want)
		}
	}
}

func genesisAnswer(t *testing.T, s GenesisStatement, mutate func(m map[string]any)) []byte {
	t.Helper()
	target, err := s.Target()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{"operation": "av_genesis", "genesis": s, "target": target, "handle": s.AppID,
		"members": s.MemberIDs(), "policy_version": 0}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestParseGenesis(t *testing.T) {
	s := vectorGenesis()
	p, err := ParseGenesis(genesisAnswer(t, s, nil), "304e0fe62f80473aa8c768916de8db65")
	if err != nil || p.Target != "7655a2f32c59fa4cec264f36e481695eaf2d883dcc7a139e47d28daf9d4070b3" {
		t.Fatalf("%+v %v", p, err)
	}
	bad := map[string]func(m map[string]any){
		"another op":     func(m map[string]any) { m["operation"] = "promote" },
		"wrong target":   func(m map[string]any) { m["target"] = strings.Repeat("00", 32) },
		"wrong handle":   func(m map[string]any) { m["handle"] = "x" },
		"wrong members":  func(m map[string]any) { m["members"] = []string{strings.Repeat("11", 32)} },
		"policy version": func(m map[string]any) { m["policy_version"] = 1 },
		"no version":     func(m map[string]any) { delete(m, "policy_version") },
		"extra field":    func(m map[string]any) { m["genesis"] = map[string]any{"app_id": s.AppID, "extra": 1} },
		"unsorted handles": func(m map[string]any) {
			x := vectorGenesis()
			x.Handles[0], x.Handles[1] = x.Handles[1], x.Handles[0]
			m["genesis"] = x
		},
		"bad handle": func(m map[string]any) { x := vectorGenesis(); x.Handles = []string{"a b"}; m["genesis"] = x },
		"n mismatch": func(m map[string]any) { x := vectorGenesis(); x.N = 2; m["genesis"] = x },
	}
	for name, mut := range bad {
		if _, err := ParseGenesis(genesisAnswer(t, s, mut), "304e0fe62f80473aa8c768916de8db65"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseGenesis(genesisAnswer(t, s, nil), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"); err == nil {
		t.Error("another app's statement was accepted")
	}
}

func TestCheckGenesisIdentities(t *testing.T) {
	a, b := fakeIdentity(t, 1), fakeIdentity(t, 2)
	s := vectorGenesis()
	s.MRENCLAVE = strings.Repeat("00", 32)
	s.Members = []GenesisMember{{MemberID: a.MemberID(), Endpoint: "198.51.100.1:1"}, {MemberID: b.MemberID(), Endpoint: "198.51.100.2:1"}}
	if s.Members[0].MemberID > s.Members[1].MemberID {
		s.Members[0], s.Members[1] = s.Members[1], s.Members[0]
		a, b = b, a
	}
	s.N = 2
	if err := CheckGenesisIdentities(s, []PinnedIdentity{a, b}); err != nil {
		t.Fatal(err)
	}
	if CheckGenesisIdentities(s, []PinnedIdentity{b, a}) == nil {
		t.Error("swapped members accepted")
	}
	if CheckGenesisIdentities(s, []PinnedIdentity{a}) == nil {
		t.Error("a missing member accepted")
	}
	s.MRENCLAVE = strings.Repeat("6b", 32)
	if CheckGenesisIdentities(s, []PinnedIdentity{a, b}) == nil {
		t.Error("another build accepted")
	}
}

// The approval carries the statement, binds av_genesis at version 0, and
// lasts no longer than asked; nothing else carries a statement.
func TestGenesisApproval(t *testing.T) {
	ids := []PinnedIdentity{fakeIdentity(t, 1)}
	p := PendingGenesis{Statement: vectorGenesis(), Raw: json.RawMessage(`{"app_id":"x"}`), Target: strings.Repeat("ab", 32)}
	a, err := GenesisApproval(p, ids, "privasys-platform-test", 200, nil)
	if err != nil || a.Operation != BindAvGenesis || a.Handle != p.Statement.AppID || a.PolicyVersion != 0 || a.maxLeft() != 200 {
		t.Fatalf("%+v %v", a, err)
	}
	for _, ttl := range []int64{1, 301} {
		if _, err := GenesisApproval(p, ids, "aud", ttl, nil); err == nil {
			t.Errorf("ttl %d accepted", ttl)
		}
	}
	p.Raw = nil
	if _, err := GenesisApproval(p, ids, "aud", 200, nil); err == nil {
		t.Error("an av_genesis without its statement was accepted")
	}
	other := ApprovalV2{Operation: vault.BindPromote, Handle: "h", Target: strings.Repeat("ab", 32), Identities: ids, Genesis: json.RawMessage(`{}`)}
	if other.check() == nil {
		t.Error("a promote carrying a statement was accepted")
	}
}
