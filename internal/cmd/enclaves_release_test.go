// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/secrets"
)

// fakeRoll plays the control plane and the identity provider for a host with a
// manager key, a public app (a), a private-image app (b) and a WASM app.
type fakeRoll struct {
	t          *testing.T
	mu         sync.Mutex
	begins     [][]string        // the handles of each batch begun
	issued     map[string]string // handle -> vault_op of the latest approval
	promoted   map[string]int    // handle -> promotes that succeeded
	stages     []string          // what each app stage asked for
	writes     []string          // every request that was not a read
	singles    int               // single-operation approvals
	failOnce   map[string]bool   // handles whose next promote fails
	failStageB bool
	admitted   map[string]bool // stages the vaults accept without a promote
	noBatch    bool
	tamper     bool
	// The owner declines on the phone: the whole batch, or one single approval.
	declineBatch  bool
	declineSingle string
	// audiences is what each app's vault-export-target reports; batchAuds
	// the audience each batch asked for.
	audiences map[string]string
	batchAuds []string
	entries   []secrets.BatchEntry
	// singleApps: vault_op of a single app policy approval -> handle, nonce.
	singleApps map[string][2]string
	exp        int64
	srv        *httptest.Server
}

const (
	mgrHandle = "enclaves.privasys.org/enc-1/data-key"
	aHandle   = "apps.privasys.org/aaaa/storage-kek/v1"
	bHandle   = "apps.privasys.org/bbbb/storage-kek/v1"
	bCred     = "apps.privasys.org/bbbb/registry-cred/default"

	// The vector of the control plane's TestProfileBindingDigest, which pins the vault's.
	fakeDigest = "d2c7e3705d7d4972586b46a55dd3fcc9992a3b9645d7352d8aadf856ab0d1a18"
)

var fakeProfile = map[string]interface{}{
	"measurements": []interface{}{
		map[string]interface{}{"Tdx": map[string]interface{}{"mrtd": "AA", "rtmr1": "bb", "rtmr2": "CC"}},
	},
	"required_oids": []interface{}{map[string]interface{}{"oid": "1.3.6.1.4.1.65230.4.2", "value": "DE"}},
}

func newFakeRoll(t *testing.T) *fakeRoll {
	f := &fakeRoll{t: t, promoted: map[string]int{}, failOnce: map[string]bool{}, issued: map[string]string{}, admitted: map[string]bool{},
		singleApps: map[string][2]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	// The fake's keys ask for no step-up on promote unless a test then puts
	// them on binding v2 (onV2): their promotes keep the plain approval.
	prev := readKeyApproval
	readKeyApproval = func(context.Context, string, string, secrets.KeyTarget, vault.Operation) (int, []secrets.PinnedIdentity, error) {
		return 0, nil, nil
	}
	t.Cleanup(func() { readKeyApproval = prev })
	return f
}

func (f *fakeRoll) reply(w http.ResponseWriter, v interface{}) { _ = json.NewEncoder(w).Encode(v) }

func fakeToken(vaultOp, nonce string, exp int64) string {
	claims, _ := json.Marshal(map[string]interface{}{"vault_op": vaultOp, "nonce": nonce, "exp": exp})
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
}

func tokenVaultOp(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		VaultOp string `json:"vault_op"`
	}
	_ = json.Unmarshal(raw, &c)
	return c.VaultOp
}

// promote records a promote, which must carry the token issued for this handle.
func (f *fakeRoll) promote(w http.ResponseWriter, handle, token string, ok interface{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// A key with no step-up is promoted on the owner's own bearer; any other
	// carries the token issued for it.
	if want := f.issued[handle]; want == "" {
		if token != "admin" {
			f.t.Errorf("the promote of %s, which needs no approval, carried %q instead of the owner's bearer", handle, token)
		}
	} else if tokenVaultOp(token) != want {
		f.t.Errorf("the promote of %s carried a token for another operation", handle)
	}
	if f.failOnce[handle] {
		delete(f.failOnce, handle)
		w.WriteHeader(http.StatusBadGateway)
		f.reply(w, map[string]string{"error": "policy version moved"})
		return
	}
	f.promoted[handle]++
	f.reply(w, ok)
}

func (f *fakeRoll) serve(w http.ResponseWriter, r *http.Request) {
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if r.Method != http.MethodGet {
		f.mu.Lock()
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
	}
	stagedVaults := func(pending, version int, handle string) []interface{} {
		if f.admitted[handle] {
			m := map[string]interface{}{"ok": true, "auto_promoted": true, "policy_version": version}
			return []interface{}{m, m}
		}
		// As the platform does, a zero pending id is left out.
		m := map[string]interface{}{"ok": true, "policy_version": version}
		if pending != 0 {
			m["pending_id"] = pending
		}
		return []interface{}{m, m}
	}
	listed := func(id int) []interface{} {
		return []interface{}{map[string]interface{}{"ok": true, "pending": []interface{}{map[string]interface{}{
			"id": id, "profile": fakeProfile, "profile_binding_digest": fakeDigest, "policy_version": 7,
		}}}}
	}
	p := r.URL.Path
	switch {
	case p == "/fido2/vault-approval/batch/begin":
		f.batchBegin(w, r)
	case p == "/fido2/vault-approval/batch/token":
		f.batchToken(w)
	case p == "/fido2/vault-approval/begin":
		var req struct {
			BindingVersion int     `json:"binding_version"`
			Operation      string  `json:"operation"`
			Handle         string  `json:"handle"`
			Target         string  `json:"target"`
			PolicyVersion  uint64  `json:"policy_version"`
			Document       *string `json:"document"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.BindingVersion == 2 && req.Operation == "app_policy" {
			// An app policy on the text with no vaults (wire formats §16).
			if req.Document == nil || vault.AppPolicyTarget([]byte(*req.Document)) != req.Target {
				f.t.Errorf("app policy begin without its document: %+v", req)
			}
			exp := time.Now().Unix() + 300
			nonce := base64.RawURLEncoding.EncodeToString([]byte("single-nonce-0000"[:16]))
			ab := vault.AppBinding{Op: vault.BindAppPolicy, Handle: req.Handle, Target: req.Target, PolicyVersion: req.PolicyVersion,
				Approver: "oidc:0:s1", Nonce: nonce, Exp: exp}
			op, _ := ab.VaultOp()
			f.mu.Lock()
			f.singles++
			f.issued[req.Handle] = op
			f.singleApps[op] = [2]string{req.Handle, nonce}
			f.exp = exp
			f.mu.Unlock()
			f.reply(w, map[string]interface{}{"publicKey": map[string]string{"challenge": op}, "vault_op": op,
				"binding": map[string]interface{}{"members": []string{}, "op": "app_policy", "handle": req.Handle, "target": req.Target,
					"policy_version": req.PolicyVersion, "approver": "oidc:0:s1", "holder_head": "-", "nonce": nonce, "exp": exp}})
			return
		}
		f.mu.Lock()
		f.singles++
		f.issued[req.Handle] = "single-" + req.Handle
		f.mu.Unlock()
		f.reply(w, map[string]interface{}{"publicKey": map[string]string{"challenge": base64.RawURLEncoding.EncodeToString([]byte(req.Handle))}})
	case p == "/fido2/vault-approval/token":
		f.mu.Lock()
		app, isApp := f.singleApps[r.URL.Query().Get("challenge")]
		exp := f.exp
		f.mu.Unlock()
		if isApp {
			if app[0] == f.declineSingle {
				w.WriteHeader(http.StatusGone)
				f.reply(w, map[string]string{"status": "declined"})
				return
			}
			f.reply(w, map[string]string{"access_token": fakeToken(r.URL.Query().Get("challenge"), app[1], exp)})
			return
		}
		raw, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("challenge"))
		if string(raw) == f.declineSingle {
			w.WriteHeader(http.StatusGone)
			f.reply(w, map[string]string{"status": "declined"})
			return
		}
		f.reply(w, map[string]string{"access_token": fakeToken("single-"+string(raw), "n", 0)})

	case p == "/api/v1/admin/enclaves/enc-1/apps":
		f.reply(w, []map[string]string{
			{"deployment_id": "dep-a2", "app_id": "app-a", "name": "a", "app_type": "container"},
			{"deployment_id": "dep-a1", "app_id": "app-a", "name": "a", "app_type": "container"},
			{"deployment_id": "dep-b", "app_id": "app-b", "name": "b", "app_type": "container"},
			{"deployment_id": "dep-w", "app_id": "app-w", "name": "w", "app_type": "wasm"},
		})
	case p == "/api/v1/admin/enclaves/enc-1/data-key/stage":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["os_release_tag"] != "tdx-v9" {
			f.t.Errorf("manager stage body %v", body)
		}
		// The vault client's own field names, as the platform passes them on.
		v := map[string]interface{}{"Success": true, "PendingID": 0, "PolicyVersion": 4, "AutoPromoted": f.admitted[mgrHandle]}
		f.mu.Lock()
		mgrAud := f.audiences["manager"]
		f.mu.Unlock()
		f.reply(w, map[string]interface{}{"handle": mgrHandle, "vaults": []interface{}{v, v}, "oidc_audience": mgrAud, "constellation_id": "con-1"})
	case p == "/api/v1/vaults" && r.URL.Query().Get("constellation") == "con-1":
		f.reply(w, map[string]interface{}{"constellation": map[string]string{"id": "con-1", "mrenclave": strings.Repeat("ab", 32)},
			"vaults": []map[string]interface{}{{"host": "v1.test", "port": 8443}}})
	case p == "/api/v1/admin/enclaves/enc-1/data-key/pending":
		f.reply(w, map[string]interface{}{"handle": mgrHandle, "vaults": []interface{}{map[string]interface{}{"Pending": []interface{}{
			map[string]interface{}{"id": 0, "profile": fakeProfile},
		}}}})
	case p == "/api/v1/admin/enclaves/enc-1/data-key/promote":
		if bearer != "admin" {
			f.t.Errorf("the manager promote route needs the admin bearer, got %q", bearer)
		}
		v := map[string]interface{}{"Success": true}
		f.promote(w, mgrHandle, r.Header.Get("X-Privasys-Step-Up"), map[string]interface{}{"vaults": []interface{}{v, v}})

	case strings.HasSuffix(p, "/vault-export-target"):
		app := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v1/apps/"), "/vault-export-target")
		f.mu.Lock()
		aud := f.audiences[app]
		f.mu.Unlock()
		f.reply(w, map[string]interface{}{"oidc_audience": aud})
	case p == "/api/v1/apps/app-a":
		f.reply(w, map[string]string{"id": "app-a", "name": "a", "vault_key_handle": aHandle})
	case p == "/api/v1/apps/app-b":
		f.reply(w, map[string]string{"id": "app-b", "name": "b", "vault_key_handle": bHandle, "registry_secret_handle": bCred})
	case p == "/api/v1/apps/app-a/deployments":
		f.reply(w, []map[string]string{{"id": "dep-a2", "version_id": "ver-a2"}, {"id": "dep-a1", "version_id": "ver-a1"}})
	case p == "/api/v1/apps/app-b/deployments":
		f.reply(w, []map[string]string{{"id": "dep-b", "version_id": "ver-b"}})
	case strings.HasSuffix(p, "/versions") && r.Method == http.MethodGet:
		f.reply(w, []map[string]string{})
	case strings.HasSuffix(p, "/stage"):
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.stages = append(f.stages, p+" "+body["enclave_id"]+" "+body["os_release_tag"])
		f.mu.Unlock()
		if strings.Contains(p, "app-b") {
			if f.failStageB {
				w.WriteHeader(http.StatusBadGateway)
				f.reply(w, map[string]string{"error": "below quorum"})
				return
			}
			f.reply(w, map[string]interface{}{"vaults": stagedVaults(5, 7, bHandle), "registry_cred": map[string]interface{}{"vaults": stagedVaults(0, 2, bCred)}})
			return
		}
		f.reply(w, map[string]interface{}{"vaults": stagedVaults(0, 7, aHandle)})
	case strings.HasSuffix(p, "/pending"):
		if strings.Contains(p, "app-b") {
			f.reply(w, map[string]interface{}{"vaults": listed(5), "registry_cred": map[string]interface{}{"vaults": listed(0)}})
			return
		}
		f.reply(w, map[string]interface{}{"vaults": listed(0)})
	case strings.HasSuffix(p, "/promote"):
		var body map[string]*int
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case body["registry_cred_pending_id"] != nil:
			if body["pending_id"] != nil {
				f.t.Errorf("a credential promote must not name an app key pending id")
			}
			f.promote(w, bCred, bearer, map[string]interface{}{"quorum": 2, "registry_cred": map[string]interface{}{"promoted": 2}})
		case strings.Contains(p, "app-b"):
			f.promote(w, bHandle, bearer, map[string]interface{}{"promoted": 2})
		default:
			f.promote(w, aHandle, bearer, map[string]interface{}{"promoted": 2})
		}
	default:
		f.t.Errorf("unexpected %s %s", r.Method, p)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeRoll) batchBegin(w http.ResponseWriter, r *http.Request) {
	if f.noBatch {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req struct {
		BindingVersion int                  `json:"binding_version"`
		Label          string               `json:"label"`
		Audience       string               `json:"audience"`
		Entries        []secrets.BatchEntry `json:"entries"`
	}
	_ = json.Unmarshal(body, &req)
	exp := time.Now().Unix() + 300
	if req.BindingVersion == 2 {
		f.appBatchBegin(w, body, exp)
		return
	}
	entries := req.Entries
	sort.Slice(entries, func(a, b int) bool { return entries[a].Handle < entries[b].Handle })
	var handles []string
	var b strings.Builder
	fmt.Fprintf(&b, "privasys-vault-approval-batch-v1\n%s\n%d\n%d", req.Label, exp, len(entries))
	for i := range entries {
		e := &entries[i]
		e.Nonce = fmt.Sprintf("n%d", i)
		sum := sha256.Sum256([]byte(fmt.Sprintf("privasys-vault-approval/v1\n%s\n%s\n%d\n%s\n%d",
			e.Handle, e.MeasurementDigest, e.PolicyVersion, e.Nonce, exp)))
		e.VaultOp = base64.RawURLEncoding.EncodeToString(sum[:])
		handles = append(handles, e.Handle)
		fmt.Fprintf(&b, "\n%s %s", e.Operation, e.VaultOp)
	}
	sum := sha256.Sum256([]byte(b.String()))
	id := base64.RawURLEncoding.EncodeToString(sum[:])
	f.mu.Lock()
	f.begins = append(f.begins, handles)
	f.batchAuds = append(f.batchAuds, req.Audience)
	for _, e := range entries {
		f.issued[e.Handle] = e.VaultOp
	}
	f.entries, f.exp = append([]secrets.BatchEntry(nil), entries...), exp
	f.mu.Unlock()
	if f.tamper {
		entries[0].MeasurementDigest = strings.Repeat("9", 64)
	}
	f.reply(w, map[string]interface{}{"batch_id": id, "publicKey": map[string]string{"challenge": id}, "exp": exp,
		"entries": entries, "push_registered": true, "approval_deeplink": "privasys-wallet://vault-approvals?batch_id=" + id})
}

// appBatchBegin answers a batch of app policies as privasys.id does (wire
// formats §16.6): each entry its own text with no vaults, its document
// required and bound by its digest.
func (f *fakeRoll) appBatchBegin(w http.ResponseWriter, body []byte, exp int64) {
	var req struct {
		Label    string `json:"label"`
		Audience string `json:"audience"`
		Entries  []struct {
			Operation     string   `json:"operation"`
			Handle        string   `json:"handle"`
			Target        string   `json:"target"`
			PolicyVersion uint64   `json:"policy_version"`
			Members       []string `json:"members"`
			Document      *string  `json:"document"`
		} `json:"entries"`
	}
	_ = json.Unmarshal(body, &req)
	sort.Slice(req.Entries, func(a, b int) bool { return req.Entries[a].Handle < req.Entries[b].Handle })
	var handles []string
	var listed []secrets.BatchEntry
	var answered []map[string]interface{}
	var b strings.Builder
	fmt.Fprintf(&b, "privasys-vault-approval-batch-v1\n%s\n%d\n%d", req.Label, exp, len(req.Entries))
	for i, e := range req.Entries {
		if e.Operation != "app_policy" || len(e.Members) != 0 || e.Document == nil || vault.AppPolicyTarget([]byte(*e.Document)) != e.Target {
			f.t.Errorf("app batch entry %d: %+v", i, e)
		}
		nonce := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("nonce-%010d", i)))
		ab := vault.AppBinding{Op: vault.BindAppPolicy, Handle: e.Handle, Target: e.Target, PolicyVersion: e.PolicyVersion,
			Approver: "oidc:0:s1", Nonce: nonce, Exp: exp}
		op, err := ab.VaultOp()
		if err != nil {
			f.t.Fatal(err)
		}
		handles = append(handles, e.Handle)
		listed = append(listed, secrets.BatchEntry{Operation: e.Operation, Handle: e.Handle, MeasurementDigest: e.Target,
			PolicyVersion: e.PolicyVersion, Nonce: nonce, VaultOp: op, Exp: exp})
		answered = append(answered, map[string]interface{}{"operation": e.Operation, "handle": e.Handle, "vault_op": op,
			"binding": map[string]interface{}{"members": []string{}, "op": e.Operation, "handle": e.Handle, "target": e.Target,
				"policy_version": e.PolicyVersion, "approver": "oidc:0:s1", "holder_head": "-", "nonce": nonce, "exp": exp}})
		fmt.Fprintf(&b, "\n%s %s", e.Operation, op)
	}
	sum := sha256.Sum256([]byte(b.String()))
	id := base64.RawURLEncoding.EncodeToString(sum[:])
	f.mu.Lock()
	f.begins = append(f.begins, handles)
	f.batchAuds = append(f.batchAuds, req.Audience)
	for _, e := range listed {
		f.issued[e.Handle] = e.VaultOp
	}
	f.entries, f.exp = listed, exp
	f.mu.Unlock()
	if f.tamper && len(answered) > 0 {
		answered[0]["binding"].(map[string]interface{})["target"] = strings.Repeat("9", 64)
	}
	f.reply(w, map[string]interface{}{"batch_id": id, "publicKey": map[string]string{"challenge": id}, "exp": exp,
		"entries": answered, "push_registered": true, "approval_deeplink": "privasys-wallet://vault-approvals?batch_id=" + id})
}

func (f *fakeRoll) batchToken(w http.ResponseWriter) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.declineBatch {
		w.WriteHeader(http.StatusGone)
		f.reply(w, map[string]string{"status": "declined"})
		return
	}
	var tokens []map[string]string
	for _, e := range f.entries {
		tokens = append(tokens, map[string]string{"operation": e.Operation, "handle": e.Handle, "vault_op": e.VaultOp,
			"access_token": fakeToken(e.VaultOp, e.Nonce, f.exp)})
	}
	f.reply(w, map[string]interface{}{"tokens": tokens})
}

func (f *fakeRoll) run(t *testing.T, ask func(string) (bool, error), mutate func(*approvalRun)) (string, error) {
	t.Helper()
	var out bytes.Buffer
	client := api.New(f.srv.URL, "admin")
	targets, err := releaseTargets(context.Background(), client, "", "enc-1", "m1", "tdx-v9", nil, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := &approvalRun{
		Label: releaseLabel("tdx-v9", "m1"), Issuer: f.srv.URL, Targets: targets, Parallel: 3, Out: &out,
		Bearer: func(context.Context) (string, error) { return "admin", nil },
		Ask:    ask,
	}
	if mutate != nil {
		mutate(run)
	}
	err = run.Run(context.Background())
	return out.String(), err
}

func declined(string) (bool, error) { return false, nil }

// neverAsk fails the test if a new approval is offered.
func neverAsk(t *testing.T) func(string) (bool, error) {
	return func(prompt string) (bool, error) {
		t.Errorf("offered after a decline: %s", prompt)
		return false, nil
	}
}

// The test platform never asks for a production approval: a key still on
// production-audience vaults is refused before anything is staged.
func TestTheTestPlatformNeverAsksForAProductionApproval(t *testing.T) {
	auth.SetPlatformAudience("privasys-platform-test")
	defer auth.SetPlatformAudience(auth.PlatformAudience)
	f := newFakeRoll(t)
	f.audiences = map[string]string{"app-a": "privasys-platform-test", "app-b": auth.PlatformAudience}
	_, err := f.run(t, declined, nil)
	if err == nil || !strings.Contains(err.Error(), "accept only production") {
		t.Fatalf("err = %v", err)
	}
	if len(f.begins) != 0 || f.singles != 0 {
		t.Errorf("asked for approvals: %v, %d singles", f.begins, f.singles)
	}
	for _, s := range f.stages {
		if strings.Contains(s, "app-b") {
			t.Errorf("staged %s", s)
		}
	}
	if a, err := vaultApprovalAudience(""); a != "privasys-platform-test" || err != nil {
		t.Errorf("unreported audience: %q, %v", a, err)
	}
}

func TestAHostThatAlreadyRunsTheReleaseAsksForNothing(t *testing.T) {
	f := newFakeRoll(t)
	for _, h := range []string{mgrHandle, aHandle, bHandle, bCred} {
		f.admitted[h] = true
	}
	out, err := f.run(t, declined, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.begins) != 0 || len(f.promoted) != 0 || f.singles != 0 {
		t.Errorf("approvals %v, singles %d, promoted %v", f.begins, f.singles, f.promoted)
	}
	if n := strings.Count(out, "already admits it"); n != 4 {
		t.Errorf("%d keys reported as already admitting:\n%s", n, out)
	}
}

func TestAFailedStageAsksForNoApproval(t *testing.T) {
	f := newFakeRoll(t)
	f.failStageB = true
	_, err := f.run(t, declined, nil)
	if err == nil || !strings.Contains(err.Error(), "nothing was approved") {
		t.Fatalf("err = %v", err)
	}
	if len(f.begins) != 0 || len(f.promoted) != 0 {
		t.Errorf("approvals %v, promoted %v", f.begins, f.promoted)
	}
}

// A preview must not leave staged profiles on real keys: it only reads.
func TestDryRunListsTheOperationsAndChangesNothing(t *testing.T) {
	f := newFakeRoll(t)
	out, err := f.run(t, declined, func(r *approvalRun) { r.DryRun = true })
	if err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 0 {
		t.Errorf("the dry run wrote: %v", f.writes)
	}
	for _, want := range []string{mgrHandle, aHandle, bHandle, bCred, "ver-a2", "ver-b", "m1",
		"registry credential", "Nothing was staged", "Digests and policy versions appear only at the real run"} {
		if !strings.Contains(out, want) {
			t.Errorf("the dry run lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ver-a1") || strings.Contains(out, fakeDigest) {
		t.Errorf("the dry run shows an old version or a digest:\n%s", out)
	}
}

// A target with nothing to change, such as a policy, still shows what it binds.
func TestDryRunOfPreparedOperationsShowsTheirBinding(t *testing.T) {
	var out bytes.Buffer
	run := &approvalRun{Label: "Policies", Parallel: 1, DryRun: true, Out: &out, Targets: []approvalTarget{{
		Name: "drive",
		Prepare: func(context.Context) ([]*approvalOp, error) {
			return []*approvalOp{{BatchEntry: secrets.BatchEntry{Operation: "app-policy", Handle: "app:aa:policy",
				MeasurementDigest: fakeDigest, PolicyVersion: 5}, Name: "drive", Kind: "app policy"}}, nil
		},
	}}}
	if err := run.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"app:aa:policy", fakeDigest, "policy_version      5"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the dry run lacks %q:\n%s", want, out.String())
		}
	}
}

func TestExclude(t *testing.T) {
	f := newFakeRoll(t)
	client := api.New(f.srv.URL, "admin")
	var out bytes.Buffer
	targets, err := releaseTargets(context.Background(), client, "", "enc-1", "m1", "tdx-v9", []string{"b"}, &out, nil)
	if err != nil || len(targets) != 2 || !strings.Contains(out.String(), "Left out: b") {
		t.Fatalf("%d targets, %v, %s", len(targets), err, out.String())
	}
	if _, err := releaseTargets(context.Background(), client, "", "enc-1", "m1", "tdx-v9", []string{"typo"}, io.Discard, nil); err == nil {
		t.Error("an unknown --exclude was accepted")
	}
}

func TestProfileBindingDigestMatchesTheVault(t *testing.T) {
	if got := profileBindingDigest(fakeProfile); got != fakeDigest {
		t.Errorf("digest %s", got)
	}
}

func TestAgreedStage(t *testing.T) {
	v := func(ok bool, pending, version float64) interface{} {
		m := map[string]interface{}{"ok": ok, "policy_version": version}
		if pending != 0 {
			m["pending_id"] = pending
		}
		return m
	}
	s, err := agreedStage([]interface{}{v(true, 0, 3), v(true, 0, 3), v(false, 9, 9)}, appStageFields, 2)
	if err != nil || s.pending != 0 || s.version != 3 || s.admitted {
		t.Errorf("pending 0: %+v, %v", s, err)
	}
	if _, err := agreedStage([]interface{}{v(true, 1, 3), v(true, 2, 3)}, appStageFields, 2); err == nil {
		t.Error("vaults that disagree were accepted")
	}
	// The vault's answer when the key already admits the profile.
	auto := map[string]interface{}{"ok": true, "auto_promoted": true, "policy_version": 3}
	if s, err := agreedStage([]interface{}{auto, auto, v(true, 4, 3)}, appStageFields, 2); err != nil || !s.admitted {
		t.Errorf("auto-promoted quorum: %+v, %v", s, err)
	}
	if s, err := agreedStage([]interface{}{auto, v(true, 4, 3), v(true, 4, 3)}, appStageFields, 2); err != nil || s.admitted || s.pending != 4 {
		t.Errorf("auto-promoted on one vault only: %+v, %v", s, err)
	}
}

func TestPolicyChangesFromAFile(t *testing.T) {
	path := t.TempDir() + "/plan.json"
	write := func(content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"apps":[{"app":"drive","allowed_callers":{"entries":[]}},{"app":"mail","seq":12}]}`)
	got, err := policyChanges(nil, path, policyChange{}, false)
	if err != nil || len(got) != 2 || got[0].AllowedCallers != `{"entries":[]}` || got[1].Seq != 12 {
		t.Fatalf("%+v, %v", got, err)
	}
	write(`{"apps":[{"app":"drive","alowed_callers":{}}]}`)
	if _, err := policyChanges(nil, path, policyChange{}, false); err == nil {
		t.Error("a misspelt field was accepted")
	}
	if _, err := policyChanges([]string{"a", "b"}, "", policyChange{Seq: 3}, true); err == nil {
		t.Error("--seq for several apps was accepted")
	}
}

// Several policies go under one approval, each uploaded with its own token.
func TestSeveralPoliciesUnderOneApproval(t *testing.T) {
	f := newFakeRoll(t)
	var mu sync.Mutex
	uploaded := map[string]string{}
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		switch {
		case strings.HasSuffix(r.URL.Path, "/policy") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"seq": 4, "document": map[string]interface{}{"owners": []string{"s1"}}})
		case strings.HasSuffix(r.URL.Path, "/policy"):
			var env struct {
				Token string `json:"approval_token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&env)
			mu.Lock()
			uploaded[parts[4]] = env.Token
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"delivered": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"name": parts[len(parts)-1]})
		}
	}))
	defer platform.Close()
	client := api.New(platform.URL, "owner")
	ids := []string{"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"}
	var targets []approvalTarget
	for _, id := range ids {
		id := id
		targets = append(targets, approvalTarget{Name: id, Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			return preparePolicy(ctx, client, id, policyChange{App: id}, nil)
		}})
	}
	var out bytes.Buffer
	run := &approvalRun{Label: "Policies of 2 apps", Issuer: f.srv.URL, Targets: targets, Parallel: 2, Out: &out,
		Bearer: func(context.Context) (string, error) { return "owner", nil }, Ask: declined}
	if err := run.Run(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(f.begins) != 1 || len(uploaded) != 2 {
		t.Fatalf("approvals %v, uploaded %d", f.begins, len(uploaded))
	}
	for _, id := range ids {
		handle := "app:" + strings.ReplaceAll(id, "-", "") + ":policy"
		if tokenVaultOp(uploaded[id]) != f.issued[handle] {
			t.Errorf("%s was uploaded with another entry's token", id)
		}
	}
}

// A key whose policy asks for no step-up on promote is promoted on the
// owner's own bearer: the wallet is not asked for an approval no vault checks.
func TestKeysWithNoStepUpArePromotedWithoutAnApproval(t *testing.T) {
	f := newFakeRoll(t)
	out, err := f.run(t, declined, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.begins) != 0 || f.singles != 0 {
		t.Fatalf("asked for approvals: %v, %d singles", f.begins, f.singles)
	}
	for _, h := range []string{mgrHandle, aHandle, bHandle, bCred} {
		if f.promoted[h] != 1 {
			t.Errorf("%s promoted %d times", h, f.promoted[h])
		}
	}
	if n := strings.Count(out, "no approval needed"); n != 4 {
		t.Errorf("%d keys reported as needing no approval:\n%s", n, out)
	}
	// Each app is staged once, for the release, on the version it runs.
	sort.Strings(f.stages)
	want := []string{"/api/v1/apps/app-a/versions/ver-a2/stage enc-1 tdx-v9", "/api/v1/apps/app-b/versions/ver-b/stage enc-1 tdx-v9"}
	if strings.Join(f.stages, "|") != strings.Join(want, "|") {
		t.Errorf("stages: %v", f.stages)
	}
}

func TestPartialFailureReportsEveryEntryAndFailsTheRun(t *testing.T) {
	f := newFakeRoll(t)
	f.failOnce[bCred] = true
	out, err := f.run(t, declined, nil)
	if err == nil || !strings.Contains(err.Error(), "1 of 4") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(out, "FAILED registry credential") || strings.Count(out, "  ok ") != 3 {
		t.Errorf("report:\n%s", out)
	}
}

// A retry prepares and promotes only what is left: the app that failed is
// staged again, the other is not, and its other key is not promoted twice.
func TestARetryCoversOnlyWhatIsLeft(t *testing.T) {
	f := newFakeRoll(t)
	f.failOnce[aHandle] = true
	asked := 0
	out, err := f.run(t, func(string) (bool, error) { asked++; return true, nil }, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if asked != 1 || len(f.begins) != 0 {
		t.Fatalf("asked %d, approvals %v", asked, f.begins)
	}
	if f.promoted[aHandle] != 1 || f.promoted[bHandle] != 1 || f.promoted[mgrHandle] != 1 {
		t.Errorf("promoted: %v", f.promoted)
	}
	if n := len(f.stages); n != 3 {
		t.Errorf("%d stages: %v", n, f.stages)
	}
}

func TestARetryLeavesOutTheOtherKeyOfTheSameApp(t *testing.T) {
	f := newFakeRoll(t)
	f.failOnce[bCred] = true
	out, err := f.run(t, func(string) (bool, error) { return true, nil }, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.promoted[bHandle] != 1 || f.promoted[bCred] != 1 {
		t.Errorf("promoted: %v", f.promoted)
	}
}

// A key that already admits the release (the host already runs it, or a retry
// re-staged it) is reported, needs nothing and is not a failure.
func TestAKeyThatAlreadyAdmitsTheReleaseIsNotPromoted(t *testing.T) {
	f := newFakeRoll(t)
	f.admitted[mgrHandle], f.admitted[aHandle], f.admitted[bHandle] = true, true, true
	out, err := f.run(t, declined, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.begins) != 0 || len(f.promoted) != 1 || f.promoted[bCred] != 1 {
		t.Errorf("approvals %v, promoted %v", f.begins, f.promoted)
	}
	if n := strings.Count(out, "already admits it"); n != 3 {
		t.Errorf("%d keys reported as already admitting:\n%s", n, out)
	}
}

// policyRun approves two app policies, which keep their approval, through the
// fake identity provider. It returns the token each app's policy was uploaded
// with.
func policyRun(t *testing.T, f *fakeRoll, mutate func(*approvalRun)) (map[string]string, string, error) {
	t.Helper()
	var mu sync.Mutex
	uploaded := map[string]string{}
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		switch {
		case strings.HasSuffix(r.URL.Path, "/policy") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"seq": 4, "document": map[string]interface{}{"owners": []string{"s1"}}})
		case strings.HasSuffix(r.URL.Path, "/policy"):
			var env struct {
				Token string `json:"approval_token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&env)
			mu.Lock()
			uploaded[parts[4]] = env.Token
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"delivered": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"name": parts[len(parts)-1]})
		}
	}))
	t.Cleanup(platform.Close)
	client := api.New(platform.URL, "owner")
	var targets []approvalTarget
	for _, id := range policyApps {
		id := id
		targets = append(targets, approvalTarget{Name: id, Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			return preparePolicy(ctx, client, id, policyChange{App: id}, nil)
		}})
	}
	var out bytes.Buffer
	run := &approvalRun{Label: "Policies of 2 apps", Issuer: f.srv.URL, Targets: targets, Parallel: 2, Out: &out,
		Bearer: func(context.Context) (string, error) { return "owner", nil }, Ask: declined}
	if mutate != nil {
		mutate(run)
	}
	err := run.Run(context.Background())
	return uploaded, out.String(), err
}

var policyApps = []string{"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"}

func policyHandle(id string) string { return "app:" + strings.ReplaceAll(id, "-", "") + ":policy" }

func TestADeclinedBatchChangesNothing(t *testing.T) {
	f := newFakeRoll(t)
	f.declineBatch = true
	uploaded, out, err := policyRun(t, f, nil)
	if !errors.Is(err, secrets.ErrDeclined) || !strings.Contains(err.Error(), "nothing was promoted or changed") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if len(uploaded) != 0 || len(f.begins) != 1 {
		t.Errorf("uploaded %v after %d approvals", uploaded, len(f.begins))
	}
}

func TestADeclineOneByOneStopsAtThatOperation(t *testing.T) {
	f := newFakeRoll(t)
	f.declineSingle = policyHandle(policyApps[1])
	uploaded, out, err := policyRun(t, f, func(r *approvalRun) { r.OneByOne = true; r.Parallel = 1 })
	if !errors.Is(err, secrets.ErrDeclined) || !strings.Contains(err.Error(), "the 1 before it were carried out") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if len(uploaded) != 1 || f.singles != 2 {
		t.Errorf("uploaded %v, %d approvals asked", uploaded, f.singles)
	}
}

func TestOneByOneIsTheFallbackWhenBatchesAreNotOffered(t *testing.T) {
	f := newFakeRoll(t)
	f.noBatch = true
	uploaded, out, err := policyRun(t, f, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.singles != 2 || len(uploaded) != 2 {
		t.Errorf("%d single approvals, uploaded %v", f.singles, uploaded)
	}
	for _, id := range policyApps {
		if tokenVaultOp(uploaded[id]) != f.issued[policyHandle(id)] {
			t.Errorf("%s was uploaded with another operation's token", id)
		}
	}
}

func TestATamperedAnswerChangesNothing(t *testing.T) {
	f := newFakeRoll(t)
	f.tamper = true
	uploaded, _, err := policyRun(t, f, nil)
	if err == nil || !strings.Contains(err.Error(), "refusing the batch") {
		t.Fatalf("err = %v", err)
	}
	if len(uploaded) != 0 {
		t.Errorf("uploaded %v", uploaded)
	}
}

// A promote that needs no approval is carried out only after the approvals:
// when the owner declines, it is left untouched, so "nothing was promoted"
// is true.
func TestADeclineLeavesThePromotesThatNeedNoApprovalUntouched(t *testing.T) {
	f := newFakeRoll(t)
	f.declineBatch = true
	promoted := false
	var out bytes.Buffer
	run := &approvalRun{Label: "Mixed", Issuer: f.srv.URL, Parallel: 2, Out: &out,
		Bearer: func(context.Context) (string, error) { return "owner", nil }, Ask: neverAsk(t),
		Targets: []approvalTarget{{Name: "mixed", Prepare: func(context.Context) ([]*approvalOp, error) {
			return []*approvalOp{
				{BatchEntry: secrets.BatchEntry{Operation: "app-policy", Handle: "app:aa:policy", MeasurementDigest: fakeDigest, PolicyVersion: 5},
					Audience: "aud", Name: "aa", Kind: "app policy",
					Apply: func(context.Context, string) (string, error) {
						t.Error("a declined policy was applied")
						return "", nil
					}},
				{BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: "apps.privasys.org/cc/storage-kek/v1"},
					Audience: "aud", Name: "cc", Kind: "app key",
					Apply: func(context.Context, string) (string, error) { promoted = true; return "ok", nil }},
			}, nil
		}}},
	}
	err := run.Run(context.Background())
	if !errors.Is(err, secrets.ErrDeclined) || !strings.Contains(err.Error(), "nothing was promoted or changed") {
		t.Fatalf("err = %v\n%s", err, out.String())
	}
	if promoted {
		t.Error("a promote that needs no approval ran before the declined approval")
	}
}

// A key whose policy cannot be read is never promoted on the bearer: the run
// stops before anything is promoted.
func TestAnUnreadablePolicyPromotesNothing(t *testing.T) {
	f := newFakeRoll(t)
	readKeyApproval = func(context.Context, string, string, secrets.KeyTarget, vault.Operation) (int, []secrets.PinnedIdentity, error) {
		return 0, nil, secrets.ErrPolicyUnreadable
	}
	_, err := f.run(t, declined, nil)
	if err == nil || len(f.promoted) != 0 || len(f.begins) != 0 {
		t.Fatalf("err = %v, promoted %v, approvals %v", err, f.promoted, f.begins)
	}
}

// In a run that mixes both, the approved operation is carried out first and
// the promote that needs no approval after it, on the owner's bearer.
func TestApprovedOperationsRunBeforeThePromotesThatNeedNone(t *testing.T) {
	f := newFakeRoll(t)
	var mu sync.Mutex
	var order []string
	record := func(what string) func(context.Context, string) (string, error) {
		return func(_ context.Context, token string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, what+" "+token)
			return "ok", nil
		}
	}
	var out bytes.Buffer
	run := &approvalRun{Label: "Mixed", Issuer: f.srv.URL, Parallel: 2, Out: &out,
		Bearer: func(context.Context) (string, error) { return "owner", nil }, Ask: neverAsk(t),
		Targets: []approvalTarget{{Name: "mixed", Prepare: func(context.Context) ([]*approvalOp, error) {
			return []*approvalOp{
				{BatchEntry: secrets.BatchEntry{Operation: "app-policy", Handle: "app:aa:policy", MeasurementDigest: fakeDigest, PolicyVersion: 5},
					Audience: "aud", Name: "aa", Kind: "app policy", Apply: record("policy")},
				{BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: "apps.privasys.org/cc/storage-kek/v1"},
					Audience: "aud", Name: "cc", Kind: "app key", Apply: record("promote")},
			}, nil
		}}},
	}
	if err := run.Run(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(order) != 2 || !strings.HasPrefix(order[0], "policy ") || order[0] == "policy owner" || order[1] != "promote owner" {
		t.Fatalf("order %v", order)
	}
}
