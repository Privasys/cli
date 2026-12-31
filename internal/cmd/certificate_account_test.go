// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/config"
)

const certRefusal = `{"code":"new_certificate_account","domains":["a.example.com","b.example.com"],"error":"send accept_new_certificate_account: true"}`

// certPlatform refuses a key change until it is accepted, and records what each
// one carried.
func certPlatform(t *testing.T) (changes *[]string) {
	t.Helper()
	keyring.MockInit()
	changes = &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			_, _ = w.Write([]byte(`{"versions":[{"id":"` + certVersion + `","version_number":1}],"enclaves":[{"id":"` + certEnclave + `"}]}`))
			return
		}
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		accepted, sent := body["accept_new_certificate_account"]
		what := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if sent {
			what += " accepted"
		}
		*changes = append(*changes, what)
		if accepted != true {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(certRefusal))
			return
		}
		_, _ = w.Write([]byte(`{"rotated":true,"migrated":true}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PRIVASYS_ENDPOINT", srv.URL)
	t.Setenv("PRIVASYS_AUDIENCE", config.DefaultAudience)
	t.Setenv("PRIVASYS_ISSUER", srv.URL)
	t.Setenv("PRIVASYS_ACCESS_TOKEN", "e30."+base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))+".s")
	return changes
}

const (
	certApp     = "11111111-1111-1111-1111-111111111111"
	certVersion = "22222222-2222-2222-2222-222222222222"
	certEnclave = "33333333-3333-3333-3333-333333333333"
)

func runCert(t *testing.T, args ...string) (stderr string, err error) {
	t.Helper()
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	var buf bytes.Buffer
	root := NewRoot()
	root.SetArgs(append(args, "--no-input"))
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&buf)
	err = root.Execute()
	return buf.String(), err
}

func TestAKeyChangeNeedsTheCertificateAccountAccepted(t *testing.T) {
	for what, args := range map[string][]string{
		"rotate-key":            {"apps", "rotate-key", certApp, certVersion, "--enclave", certEnclave, "--yes"},
		"migrate-constellation": {"apps", "migrate-constellation", certApp, "--yes"},
	} {
		changes := certPlatform(t)
		// --yes, --quiet and --json accept nothing and hide nothing, and a
		// flag that misses one of the domains is no acceptance.
		for _, extra := range [][]string{nil, {"--quiet", "--json"}, {"--" + certAccountFlag, "a.example.com"}} {
			*changes = nil
			stderr, err := runCert(t, append(append([]string{}, args...), extra...)...)
			var refused *certAccountError
			if !errors.As(err, &refused) || !strings.Contains(err.Error(), "--"+certAccountFlag+" a.example.com,b.example.com") {
				t.Errorf("%s %v: %v", what, extra, err)
			}
			if code, exit := classify(err); code != "new_certificate_account" || exit != 1 {
				t.Errorf("%s: classified %s, %d", what, code, exit)
			}
			if !strings.Contains(stderr, "  a.example.com\n  b.example.com\n") || !strings.Contains(stderr, "accounturi") {
				t.Errorf("%s %v: the domains and the effect were not shown: %q", what, extra, stderr)
			}
			if got := strings.Join(*changes, ", "); got != what {
				t.Errorf("%s %v sent: %s", what, extra, got)
			}
		}
		// Named in full: shown first, then sent.
		*changes = nil
		stderr, err := runCert(t, append(append([]string{}, args...), "--"+certAccountFlag, "B.example.com, a.example.com")...)
		if err != nil || !strings.Contains(stderr, "  a.example.com\n") {
			t.Errorf("%s accepted: %v, %q", what, err, stderr)
		}
		if got := strings.Join(*changes, ", "); got != what+", "+what+" accepted" {
			t.Errorf("%s accepted sent: %s", what, got)
		}
	}
}

// Refused before anything exists: the key file was written, and the message
// says what to do with it.
func TestKeyRotateRefusedKeepsItsKeyFile(t *testing.T) {
	changes := certPlatform(t)
	file := filepath.Join(t.TempDir(), "new.key")
	_, err := runCert(t, "apps", "key", "rotate", certApp, "--out", file)
	var refused *certAccountError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "--from-file "+file) {
		t.Errorf("got %v", err)
	}
	if b, rerr := os.ReadFile(file); rerr != nil || len(b) != 32 {
		t.Errorf("the key file: %d bytes, %v", len(b), rerr)
	}
	if got := strings.Join(*changes, ", "); got != "rotate" {
		t.Errorf("sent: %s", got)
	}
}

// Both halves of an owner-held key's rotation carry the one decision, and
// nothing is sent without it when the platform does not ask.
func TestOneDecisionForBothHalves(t *testing.T) {
	refusal := &api.StatusError{Status: http.StatusConflict, Body: []byte(certRefusal)}
	var shown bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&shown)
	var sent []bool
	half := func(accepted bool) error {
		sent = append(sent, accepted)
		if !accepted {
			return refusal
		}
		return nil
	}
	ca := certAccount{cmd: cmd, env: &Env{NoInput: true}, named: []string{"a.example.com", "b.example.com"}}
	if err := errors.Join(ca.change(half), ca.change(half)); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 3 || sent[0] || !sent[1] || !sent[2] || strings.Count(shown.String(), "a.example.com") != 1 {
		t.Errorf("sent %v, shown %q", sent, shown.String())
	}

	ca = certAccount{cmd: cmd, env: &Env{NoInput: true}, named: []string{"a.example.com"}}
	for i := 0; i < 2; i++ {
		if err := ca.change(func(accepted bool) error {
			if accepted {
				t.Error("accepted without being asked")
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	// Another refusal, or one that names no domain, is never accepted.
	for _, body := range []string{`{"error":"busy"}`, `{"code":"new_certificate_account","domains":[]}`} {
		other := &api.StatusError{Status: http.StatusConflict, Body: []byte(body)}
		calls := 0
		if err := ca.change(func(bool) error { calls++; return other }); err != error(other) || calls != 1 {
			t.Errorf("%s: %v after %d calls", body, err, calls)
		}
	}
}

// After a key change the certificate is still there and its record is wrong:
// the new record is shown.
func TestDomainsShowTheRecordOnceIssued(t *testing.T) {
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := showDomains(cmd, &Env{Format: "table"}, map[string]interface{}{"domains": []interface{}{map[string]interface{}{
		"hostname": "a.example.com", "direct": map[string]interface{}{"issued": true, "caa_record": "a.example.com. CAA 0 issue x"},
	}}}, nil)
	if err != nil || !strings.Contains(out.String(), "a.example.com. CAA 0 issue x") {
		t.Errorf("%v: %q", err, out.String())
	}
}
