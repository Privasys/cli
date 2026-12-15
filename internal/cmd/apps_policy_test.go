package cmd

// The binding this CLI asks the identity provider to fix is recomputed inside
// an enclave, by code in another repository. This test holds that contract:
// the digest is of the exact document bytes uploaded, and the binding is the
// newline-joined tuple both sides build.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// binding mirrors the runtime's apppolicy.Binding and the identity provider's
// computeVaultApprovalBinding.
func binding(handle, measurementHex string, policyVersion uint64, nonce string, exp int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\n%s\n%s\n%d\n%s\n%d",
		"privasys-vault-approval/v1", handle, measurementHex, policyVersion, nonce, exp)))
	return hex.EncodeToString(sum[:])
}

func TestPolicyDocumentDigestIsOfTheUploadedBytes(t *testing.T) {
	doc := map[string]any{
		"v":            1,
		"app_id":       "11112222333344445555666677778888",
		"seq":          uint64(3),
		"dependencies": json.RawMessage(`{"entries":[{"app_id":"aaaa"}]}`),
	}
	docBytes, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(docBytes)
	digest := hex.EncodeToString(sum[:])

	envelope, err := json.Marshal(map[string]any{
		"document":       json.RawMessage(docBytes),
		"approval_token": "token",
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Document json.RawMessage `json:"document"`
	}
	if err := json.Unmarshal(envelope, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.Document) != string(docBytes) {
		t.Fatalf("the envelope changed the document:\n sent %s\n got  %s", docBytes, got.Document)
	}
	again := sha256.Sum256(got.Document)
	if hex.EncodeToString(again[:]) != digest {
		t.Fatal("the digest does not match the bytes that travel")
	}
}

// A binding is for one document at one sequence: change either and the
// approval no longer matches, which is what stops a valid approval installing
// something else.
func TestBindingCoversDocumentAndSequence(t *testing.T) {
	handle := "app:11112222333344445555666677778888:policy"
	base := binding(handle, "aa", 3, "nonce", 1789000000)
	for name, got := range map[string]string{
		"other document": binding(handle, "bb", 3, "nonce", 1789000000),
		"other sequence": binding(handle, "aa", 4, "nonce", 1789000000),
		"other app":      binding("app:9999:policy", "aa", 3, "nonce", 1789000000),
		"other nonce":    binding(handle, "aa", 3, "other", 1789000000),
		"other expiry":   binding(handle, "aa", 3, "nonce", 1789000001),
	} {
		if got == base {
			t.Errorf("%s produced the same binding", name)
		}
	}
	if binding(handle, "aa", 3, "nonce", 1789000000) != base {
		t.Error("the same inputs gave a different binding")
	}
}

// The wallet shows this above Approve, so a widened caller list reads in
// words, not only as a digest.
func TestPolicySummary(t *testing.T) {
	doc := map[string]any{
		"allowed_callers": json.RawMessage(`{"entries":[{"app_id":"*"}],"platforms":["352d9a0b1111","b04383652222","c0553333","d4604444"]}`),
		"dependencies":    json.RawMessage(`{"entries":[{"app_id":"1c1f8b44-1829-4806-85a1-0158f6ddcfd0"}]}`),
	}
	got := policySummary(doc)
	want := "Callers: any attested app, on 4 machines (352d9a0b…, b0438365…, c0553333, …)\nDepends on: 1 app (1c1f8b44…)"
	if got != want {
		t.Fatalf("summary:\n%s\nwant:\n%s", got, want)
	}
	if got := policySummary(map[string]any{
		"allowed_callers": json.RawMessage(`{"entries":[{"app_id":"72d84c2d52184705909518688fd68cfb"}]}`),
		"approver":        "r2C7Km0L2j0TbNuIPWd2JaxsayWawjP7jvRtMlBzVPw",
	}); got != "Callers: 1 app (72d84c2d…), on any machine\nHands approval of future policies to r2C7Km0L…" {
		t.Fatalf("pinned caller: %q", got)
	}
	if got := policySummary(map[string]any{}); got != "Callers: none listed" {
		t.Fatalf("empty: %q", got)
	}
}

func TestNormalisePolicyDomains(t *testing.T) {
	got, err := normalisePolicyDomains([]string{" Shop.Example.COM. ", "shop.example.com", "", "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "shop.example.com" || got[1] != "api.example.com" {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{"*.example.com", "https://shop.example.com", "shop.example.com:443", "localhost", "a b.com"} {
		if _, err := normalisePolicyDomains([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	many := make([]string, maxPolicyDomains+1)
	for i := range many {
		many[i] = fmt.Sprintf("h%d.example.com", i)
	}
	if _, err := normalisePolicyDomains(many); err == nil {
		t.Error("more than the runtime accepts was allowed")
	}
}

func TestPolicySummaryNamesApps(t *testing.T) {
	names := map[string]string{"aaaa1111bbbb2222": "Drive", "cccc3333dddd4444": "Confidential AI"}
	doc := map[string]any{
		"allowed_callers": json.RawMessage(`{"entries":[{"app_id":"aaaa1111bbbb2222"}]}`),
		"dependencies":    json.RawMessage(`{"entries":[{"app_id":"cccc3333dddd4444"},{"app_id":"eeee5555ffff6666"}]}`),
	}
	got := policySummaryNamed(doc, func(id string) string { return names[id] })
	want := "Callers: 1 app (Drive), on any machine\nDepends on: 2 apps (Confidential AI, eeee5555…)"
	if got != want {
		t.Fatalf("summary:\n%s\nwant:\n%s", got, want)
	}
}

func TestPolicySummaryNamesDomains(t *testing.T) {
	s := policySummary(map[string]any{"domains": []string{"shop.example.com"}})
	if !strings.Contains(s, "shop.example.com") {
		t.Errorf("summary %q does not show the domains the approver is granting", s)
	}
}

// Approving one change must keep the rest of the stored document.
func TestMergeStoredPolicyKeepsTheRest(t *testing.T) {
	var stored any
	if err := json.Unmarshal([]byte(`{
		"v":1,"app_id":"abc","seq":4,"issued_at":1,"approver":"someone",
		"owners":["sub-1"],
		"allowed_callers":{"entries":[{"app_id":"x"}],"platforms":["p1"]},
		"dependencies":{"entries":[{"app_id":"y"}]},
		"constellation":{"mrenclave":"m","endpoints":["e:1"]},
		"domains":["shop.example.com"],
		"metrics_readers":["sub-2"]}`), &stored); err != nil {
		t.Fatal(err)
	}
	doc := mergeStoredPolicy(stored)
	for _, key := range []string{"v", "app_id", "seq", "issued_at", "approver"} {
		if _, ok := doc[key]; ok {
			t.Errorf("%s must not carry over", key)
		}
	}
	for _, key := range []string{"owners", "allowed_callers", "dependencies", "constellation", "domains", "metrics_readers"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("%s must carry over", key)
		}
	}
	if d := doc["domains"].([]string); len(d) != 1 || d[0] != "shop.example.com" {
		t.Errorf("domains = %v", d)
	}
	if !strings.Contains(policySummary(doc), "Callers: 1 app (x), on 1 machine (p1)") {
		t.Errorf("summary of the merged document = %q", policySummary(doc))
	}
	if len(mergeStoredPolicy(nil)) != 0 {
		t.Error("no stored document gives an empty one")
	}
}

func TestPolicySummaryClearedDomains(t *testing.T) {
	if s := policySummary(map[string]any{"domains": []string{}}); !strings.Contains(s, "Serves no hostname directly") {
		t.Errorf("summary = %q", s)
	}
}
